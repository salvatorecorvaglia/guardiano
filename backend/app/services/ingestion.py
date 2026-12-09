"""Scan ingestion orchestration: prepare -> match -> preview or persist."""

import hashlib
import logging
import time
from collections.abc import Callable
from datetime import datetime

from pydantic import ValidationError
from sqlalchemy import String, any_, cast, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import Asset, Finding, Scan, User
from app.models.base import utcnow
from app.parsers.base import NormalizedFinding
from app.schemas.asset import AssetCreate
from app.services import metrics
from app.services.asset_names import NameConflict, lock_name, matches
from app.services.errors import IngestBusy, NotFound, ValidationFailed
from app.services.scan_context import ScanContext
from app.services.scan_persistence import persist_scan
from app.services.scan_preview import preview_scan
from app.services.scan_report import (
    _SCAN_LIMITS,
    PreparedReport,
    _clean,
    prepare_report,
)
from app.services.scan_report import (
    IngestOptions as IngestOptions,
)
from app.services.scan_report import (
    is_preview as is_preview,
)
from app.services.scan_report import (
    prepare_findings as prepare_findings,
)
from app.services.scan_report import (
    sanitize as sanitize,
)
from app.services.scan_report import (
    sanitize_component as sanitize_component,
)
from app.services.scope import Scope

log = logging.getLogger(__name__)
_CHUNK = 1000
_LOCK_NAMESPACE = 0x6764


def lock_report_findings(
    db: Session, asset_id: int, prepared: PreparedReport, opts: IngestOptions, now: datetime
) -> None:
    """Lock only possible mutations, once and in the same ID order as bulk triage.

    Resolution candidates deliberately include closed findings: a concurrent triager
    might reopen them before resolution. Tool, type, identity and first-seen are stable
    under triage; the per-asset advisory lock serializes changes to them by other scans.
    Arrays keep maximum-size reports below PostgreSQL's bind-parameter limit.
    """
    conditions = []
    if keys := list(prepared.findings.by_key):
        conditions.append(Finding.dedup_key == any_(cast(keys, ARRAY(String(64)))))
    if settings.dedup_fingerprints:
        fingerprints = sorted({f.fingerprint for f in prepared.findings.by_key.values() if f.fingerprint})
        if fingerprints:
            conditions.append(Finding.fingerprint == any_(cast(fingerprints, ARRAY(String(200)))))
    if opts.close_missing and (keys or opts.allow_empty):
        conditions.append(
            Finding.type.in_({prepared.scan_type, *prepared.report.covered_types})
            & Finding.tools.overlap(sorted(prepared.findings.tools))
            & (Finding.first_seen_at <= now)
        )
    if conditions:
        # Consume IDs as a stream: the lock belongs to the transaction, not to this result list.
        for _ in db.execute(
            select(Finding.id)
            .where(Finding.asset_id == asset_id, or_(*conditions))
            .order_by(Finding.id)
            .with_for_update(of=Finding)
            .execution_options(yield_per=1000)
        ):
            pass


def get_or_create_asset(db: Session, name: str, scope: Scope, *, wait: bool = True) -> Asset:
    """Case-insensitive lookup; creation is race-safe, including between different casings.

    ``scope`` is required, not defaulted: naming an asset must not be a way around the check the
    ``asset_id`` path performs. An existing asset the caller may not see is reported as missing,
    exactly as looking it up by id would be.
    """
    name = name.strip()
    if not name:
        raise ValidationFailed("Asset name cannot be blank")
    lock_name(db, name, wait=wait)
    found = matches(db, name)
    if len(found) > 1:
        raise NameConflict("Asset name is ambiguous; use asset_id and resolve the legacy name collision")
    asset = found[0] if found else None
    if asset is None:
        try:
            AssetCreate(name=name)
        except ValidationError as exc:
            raise ValidationFailed("Invalid asset name") from exc
        now = utcnow()
        db.execute(
            pg_insert(Asset)
            .values(
                name=name,
                type="repository",
                description="Created automatically on scan ingestion",
                criticality="medium",
                tags=[],
                created_at=now,
                updated_at=now,
            )
            .on_conflict_do_nothing(index_elements=["name"])
        )
        asset = matches(db, name)[0]
    # Checked last, so it also covers an asset another request created while this one waited.
    if not scope.owns(asset):
        raise NotFound("Asset not found")
    return asset


def match_by_fingerprint(
    db: Session, asset: Asset, batch: dict[str, NormalizedFinding], existing: dict[str, Finding]
) -> dict[str, Finding]:
    """Findings whose key changed (the code moved) but whose scanner fingerprint is unchanged.

    Only used when DEDUP_FINGERPRINTS is on. Matching is per asset, type, rule and fingerprint, and only
    against findings the report did not already match by key, so one stored finding is claimed at most once.
    """
    wanted = {key: nf for key, nf in batch.items() if key not in existing and nf.fingerprint}
    if not wanted:
        return {}
    claimed = {f.id for f in existing.values()}
    rows = []
    fingerprints = sorted({nf.fingerprint for nf in wanted.values()})
    for start in range(0, len(fingerprints), _CHUNK):
        rows.extend(
            db.scalars(
                select(Finding)
                .where(
                    Finding.asset_id == asset.id,
                    Finding.fingerprint.in_(fingerprints[start : start + _CHUNK]),
                )
                .execution_options(populate_existing=True)
                .order_by(Finding.id)
            )
        )
    by_identity: dict[tuple[str, str | None, str], Finding] = {}
    for f in rows:
        # A duplicate identity would be ambiguous, so keep the oldest and ignore the rest.
        by_identity.setdefault((f.type, (f.rule_id or "").lower(), f.fingerprint), f)

    moved: dict[str, Finding] = {}
    for key, nf in wanted.items():
        f = by_identity.get((nf.type, (nf.rule_id or "").lower(), nf.fingerprint))
        if f is not None and f.id not in claimed:
            claimed.add(f.id)
            moved[key] = f
    return moved


def ingest_report(
    db: Session, raw: bytes | Callable[[], bytes], asset: Asset, user: User | None, opts: IngestOptions
) -> Scan:
    """Parse, deduplicate and store one report. Timed in one place, for both the preview and full paths."""
    started = time.perf_counter()
    if callable(raw):
        if not db.scalar(select(func.pg_try_advisory_xact_lock(_LOCK_NAMESPACE, asset.id))):
            raise IngestBusy("A scan for this asset is already being ingested; retry shortly")
    else:
        db.execute(select(func.pg_advisory_xact_lock(_LOCK_NAMESPACE, asset.id)))
    # Shared by API processes and CLI callers, released on transaction completion or disconnect.
    for slot in range(settings.max_concurrent_ingests):
        if db.scalar(select(func.pg_try_advisory_xact_lock(0x6769, slot))):
            break
    else:
        raise IngestBusy("Scan ingestion is busy; retry the upload shortly")
    scan = _ingest_report(db, raw() if callable(raw) else raw, asset, user, opts)
    if settings.metrics_enabled:
        metrics.record_ingest(
            scan.format or "unknown",
            scan.scan_type,
            time.perf_counter() - started,
            preview=scan.source == "preview",
        )
    return scan


def _ingest_report(db: Session, raw: bytes, asset: Asset, user: User | None, opts: IngestOptions) -> Scan:
    now = opts.now or utcnow()
    prepared = prepare_report(raw, asset.id, opts)
    report, scan_type = prepared.report, prepared.scan_type
    tool_name = prepared.findings.tool_name
    batch = prepared.findings.by_key
    preview = is_preview(asset, opts)
    scan = Scan(
        asset_id=asset.id,
        scan_type=scan_type,
        tool_name=tool_name,
        tool_version=_clean(report.tool_version, _SCAN_LIMITS["tool_version"]) or None,
        format=report.format,
        branch=_clean(opts.branch, _SCAN_LIMITS["branch"]) or None,
        commit_sha=_clean(opts.commit_sha, _SCAN_LIMITS["commit_sha"]) or None,
        source="preview" if preview else opts.source,
        uploaded_by_id=user.id if user else None,
        file_name=_clean(opts.file_name, _SCAN_LIMITS["file_name"]) or None,
        file_sha256=hashlib.sha256(raw).hexdigest(),
        inventory_complete=report.inventory_complete,
        created_at=now,
    )
    db.add(scan)
    db.flush()

    # Lock in ID order, shared with bulk triage, before reading mutable finding state.
    if not preview:
        lock_report_findings(db, asset.id, prepared, opts, now)

    # 2. Load existing findings for these keys.
    existing: dict[str, Finding] = {}
    keys = list(batch)
    for i in range(0, len(keys), _CHUNK):
        rows = db.scalars(
            select(Finding)
            .where(Finding.asset_id == asset.id, Finding.dedup_key.in_(keys[i : i + _CHUNK]))
            .execution_options(populate_existing=True)
        ).all()
        existing.update({f.dedup_key: f for f in rows})

    # 2a. Follow findings whose line moved, when the scanner gave us a fingerprint.
    moved = match_by_fingerprint(db, asset, batch, existing) if settings.dedup_fingerprints else {}
    existing.update(moved)

    context = ScanContext(asset, scan, opts, prepared, existing, moved, now)
    return preview_scan(db, context) if preview else persist_scan(db, context)
