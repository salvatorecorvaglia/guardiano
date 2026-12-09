"""Measure production search SQL on a fresh disposable PostgreSQL database."""

import argparse
import json
from pathlib import Path

from sqlalchemy import event, insert, text

from app.api.v1.search import search
from app.core.db import SessionLocal, engine
from app.core.schema import initialize_schema
from app.core.testdb import validate_test_database
from app.models import Asset, Component
from app.services.scope import GLOBAL


def profile(db):
    queries = []

    def capture(_conn, _cursor, statement, params, _context, _many):
        if statement.lstrip().startswith("SELECT"):
            queries.append((statement, params))

    with engine.connect() as conn:
        event.listen(conn, "before_cursor_execute", capture)
        with SessionLocal(bind=conn) as session:
            result = search(q="needle", limit=8, scope=GLOBAL, db=session)
        event.remove(conn, "before_cursor_execute", capture)
    plans = []
    for statement, params in queries:
        plan = (
            db.connection()
            .exec_driver_sql(f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {statement}", params)
            .scalar_one()[0]
        )
        plans.append({"execution_ms": plan["Execution Time"], "plan": plan["Plan"]})
    return {"results": result.model_dump(), "plans": plans}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    validate_test_database(str(engine.url))
    initialize_schema()
    with SessionLocal() as db:
        if db.scalar(text("SELECT EXISTS (SELECT 1 FROM assets)")):
            raise SystemExit("Use a fresh disposable database")
        ids = db.scalars(
            insert(Asset).returning(Asset.id),
            [{"name": f"service-{i}"} for i in range(10_000)] + [{"name": "needle-service"}],
        ).all()
        for start in range(0, 100_000, 1000):
            db.execute(
                insert(Component),
                [
                    {
                        "asset_id": ids[i % len(ids)],
                        "key": str(i),
                        "name": f"package-{i}" if i % 10000 else f"needle-{i}",
                        "purl": f"pkg:generic/package-{i}",
                    }
                    for i in range(start, start + 1000)
                ],
            )
        db.commit()
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text("VACUUM ANALYZE assets"))
            conn.execute(text("VACUUM ANALYZE components"))
        report = {"initial": profile(db), "repeat": profile(db)}
        args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
