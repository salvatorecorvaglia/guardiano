# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Update FastAPI to `0.170.9`, regenerate the frontend API types, and update
  `json-schema-to-typescript` to `18.5.0`.
- Run frontend lint and formatting checks from the repository root.
- Update pnpm to `12.31.0` and Biome to `2.6.12`.
- Configure Dependabot cooldowns, grouped minor and patch updates, and scoped
  commit messages; ignore PostgreSQL major updates and remove the root directory
  from Docker checks.

## [1.4.1] - 2026-12-23

### Added

- Add a GitHub Pages site with a walkthrough of the vulnerability management
  workflow and instructions for running Guardiano locally.

### Changed

- Require Node.js `24.15.0` or later for the frontend.
- Deploy the GitHub Pages site from `site/` with GitHub Actions.
- Update Lucide to `1.94.0`, React Router to `7.18.8`, Playwright to `1.66.0`,
  Vite to `8.4.4`, and Biome and its schema to `2.6.11`. Refresh the frontend
  lockfile.
- Raise the FastAPI pin to `0.168.1`, refresh the Python lockfiles including
  Uvicorn `0.58.0` and Ruff `0.17.7`, and raise the database image
  `krb5-libs` minimum to `1.22.4-r0`.
- Expand Git and Docker ignore rules to exclude local runtime and deployment
  state, secrets, caches, test output, and agent tooling from commits and the
  backend and frontend build contexts.
- Rename the Docker Compose files to `compose.yaml` and
  `compose.production.yaml` and update workflows, deployment scripts, and
  comments to use them.

### Security

- Require `POSTGRES_PASSWORD` and `SECRET_KEY` in Docker Compose. Reject the
  example key and keys shorter than 32 characters in production. Generate a
  random key for standalone development when no custom key is set.

## [1.4.0] - 2026-12-11

### Added

- Add trigram indexes for asset names, component names, and package URLs to speed
  up substring searches.
- Add separate metrics for overdue runnable jobs and long-running jobs.
- Add search and upload contention benchmarks, dashboard request measurements,
  and concurrent session and team membership regression tests.

### Changed

- Update Lucide to `1.85.0` and Recharts to `3.11.3`.
- Refresh the Python lockfile, including AnyIO `4.16.0`, Starlette `1.10.0`, and Uvicorn `0.55.0`.
- Synchronize the hash-locked Python requirements exports and check them before
  installing dependencies in CI.
- Bind the local Compose web port to loopback by default.
- Rehearse upgrades with the target backend image on an isolated backup and
  verify migrations, readiness, credential decryption, and inventory access
  before migrating the live database.
- Reject contended scan uploads before reading the full report into application
  memory. The bundled GitHub and GitLab integrations retry explicit
  `ingest_busy` responses with bounded backoff.
- Show scan counts and gate outcomes by default in bundled CI integrations.
  Detailed output is opt-in. The GitLab template no longer publishes the raw
  scan response as an artifact.
- Load chart code only on routes that use it and stream findings exports to
  disk where the browser supports a save-file picker.
- Update TanStack Query to `5.108.7`, Lucide to `1.89.0`, Playwright to `1.65.2`, Vite to `8.4.2`, and Biome and its schema to `2.6.10`.

### Fixed

- Serialize session revocation and team membership replacements. Team edits save
  metadata and membership atomically, and sign-out revokes access tokens tied
  to the current session family. Previously issued access tokens retain their
  existing expiration behavior.
- Reject preview scans as explicit comparison baselines. Keep scan details and
  findings available when a comparison request fails.
- Support Unicode filenames for SBOM and VEX downloads, align validation for
  newly created asset names, and skip default assignment when the assignee
  cannot access the asset.
- Show failed sign-out with a retry path and improve keyboard focus in dialogs,
  mobile navigation, and the scan file picker.
- Batch stale-finding updates and limit VEX import locks to candidate findings.

### Security

- Encrypt queued password-reset tokens, redact them from administrator job
  responses, and remove them after completion or when they become unusable.
  The upgrade invalidates outstanding legacy reset links and clears plaintext
  reset messages from stored jobs. Upgrade the backend and worker together.

## [1.3.2] - 2026-11-29

### Changed

- Publish the CI-verified backend, frontend, and PostgreSQL images to Docker Hub
  under versioned tags, replacing GitHub Container Registry publication.
  GitHub releases now include `production-images.tar.gz`, its SHA-256 checksum,
  and `production-images.env` with the published image digests.
- Update pnpm to `12.23.0`, TanStack Query to `5.108.4`, Lucide to `1.78.0`, and
  Autoprefixer to `10.7.0`. Refresh the frontend lockfile and pnpm release-age exceptions.
- Raise the HTTPX minimum to `0.29.0` and refresh the Python lockfile.
- Update `docker/login-action` to `4.8.0` in the release workflow.

## [1.3.1] - 2026-11-23

### Changed

- Update SQLAlchemy to `2.1.9`, FastAPI to `0.164.0`, raise the python-multipart minimum to `0.0.34`, and refresh the Python lockfile.
- Update TanStack Query to `5.108.0`, Lucide to `1.75.0`, Recharts to `3.11.0`, and Vitest with V8 coverage to `5.1.1`; refresh frontend dependency overrides and the lockfile.
- Update React Router to `7.18.6` and refresh Python dependency lockfiles.
- Update container bases to Python `3.15`, PostgreSQL `18`, and Node.js `26`; install the frontend package manager at the version declared in package.json.
- Add weekly Dependabot checks for GitHub Actions, frontend and Python dependencies, and container bases; refresh CI actions.
- Preserve tag-triggered CI runs and skip external vulnerability audits and image scans during release checks.

## [1.3.0] - 2026-11-16

### Added

- Paginated asset and user search APIs, selected-item lookup, and searchable
  selectors that retain selected identities across searches and respect asset visibility.
- `bind-oidc-identities --legacy-issuer` for explicitly binding existing SSO
  accounts to their original identity provider after migration.
- `check-asset-names` to report legacy asset-name collisions without merging histories.
- Backend line and branch coverage enforcement at 80%, coverage benchmarks, and
  expanded upgrade rehearsals for SSO migration and local administrator recovery.

### Changed

- Bind SSO identities to both issuer and subject, validate provider discovery,
  token, key-set and identity fields, and reject unbound legacy identities.
  Existing SSO installations must apply migrations and run
  `bind-oidc-identities --legacy-issuer` with the original trusted issuer before
  resuming SSO traffic; previous sessions are revoked. Rollback requires restoring
  a verified backup.
- Calculate coverage totals and the bounded uncovered-asset list in SQL from one
  database snapshot instead of loading the full asset inventory.
- Refresh application dependencies, lockfiles, tooling and CI browser images,
  and update backend, frontend and database runtime packages.

### Fixed

- Apply consistent trimmed, case-insensitive asset-name matching across creation,
  renaming and ingestion; serialize concurrent creation and reject ambiguous
  legacy names with HTTP 409 instead of selecting an arbitrary asset.
- Align scan preview details, severity counts and quality gates with auto-triage
  and persisted finding transitions. Preserve `scanner_severity` and report
  `would_resolve` counts without changing inventory.
- Bound both compressed and decoded external response bodies, reject malformed
  encodings, and return controlled errors for invalid identity-provider and tracker
  responses without exposing response bodies.
- Serialize concurrent SLA policy replacements to preserve atomic changes and
  accurate audit records.
- Clean up expired password-reset credentials even when history retention is
  disabled, draining worker backlogs in transactions of at most 1,000 records.
- Show risk-acceptance lookup failures with a retry action and prevent edits or
  modal dismissal while an acceptance request is being submitted.

## [1.2.0] - 2026-10-28

### Added

- Add controlled Compose image updates with health checks, a persistent image journal, and recovery to previous images.
- Require encrypted backup and restore verification before updates; stop writes when schema changes prevent safe image rollback.

### Fixed

- Updated the frontend runtime's curl and libcurl packages for CVE-2026-92392.
- CI tears down the container job cleanly when it fails before the disposable
  production environment is created.

### Changed

- Update frontend dependencies and Biome to `2.6.3`.
- Refresh the project logo and README.

## [1.1.0] - 2026-10-24

### Added

- Production operations helper for generating configuration with secure defaults,
  validating deployment settings and pinned image digests, deploying, and running
  smoke checks.
- Encrypted database backups, restore drills with optional application checks,
  off-host backup uploads through rclone, and systemd backup scheduling.
- Health metrics collection, systemd health checks, Prometheus monitoring and alert
  examples, and a Caddy HTTPS reverse proxy example.
- CI audits for production dependencies and container images, plus production
  startup, MFA, report ingestion, and encrypted restore checks.
- Release publishing of the container images verified by CI to GitHub Container
  Registry, with image digests attached as `release-images.env`.
- Reproducible SQL-plan, connection-pool queue-wait and maximum-upload HTTP
  memory probes under `backend/benchmarks`.

### Changed

- Ingestion locks only matching, fingerprint and scanner-resolution candidates;
  persistence flushes bounded batches within one atomic transaction.
- Automatic ticket candidate selection and KEV matching run in SQL, with bounded
  job creation that preserves the shared per-scan ticket limit.
- Analytics intersects status and severity intervals to reduce history-query sorts.
- Backend images use a digest-pinned Alpine runtime to eliminate the previously
  reported Debian high-severity vulnerabilities.
- Enforcing SSO now rejects existing local sessions as well as password sign-ins.
- Integration destinations with linked tickets or pending work must be replaced
  by a new integration; credentials and operational settings remain editable.
- SLA cache refreshes reuse request connections, and report rankings and triage
  matching apply their filters consistently before limiting results.
- Hardened the production Compose configuration with required secrets, explicit
  environment files, bounded container logs, and init processes.
- Added a dedicated PostgreSQL runtime image alongside the backend and frontend
  images.
- Expanded the README with report format identifiers, API upload behavior,
  configuration guidance, production operations, and local development workflows.

### Fixed

- Full-size uploads now pass the frontend proxy with multipart metadata; oversized
  report files remain rejected by the backend.
- Updated the frontend runtime's Brotli library for CVE-2026-111497.
- Indexed SARIF artifact locations no longer collapse distinct findings, and
  complete combined reports remove obsolete scanner attribution.
- MFA management now enforces persistent per-account attempt limits.
- Ticket creation rechecks integration availability and destination changes;
  automatic tickets and SCM feedback respect integration asset restrictions.
- Concurrent product and gate creation, large JSON integers, and disabled manual
  report sends return consistent results instead of errors or false success.
- Asset, finding, scan and gate-policy pages reset local state when their resource
  changes, and gate-policy fields are disabled while saving or deleting.
- Desktop resizing releases mobile focus restrictions, and notifications expose
  failures and retry actions.
- Finding history includes severity transitions, and CI examples use the maintained
  action with explicit pull-request previews and quality-gate enforcement.

## [1.0.0] - 2026-10-22

### Added

- First implementation of Guardiano.
