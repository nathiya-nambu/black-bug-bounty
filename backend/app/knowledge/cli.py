"""CLI runner to ingest Claude-BugHunter and Claude-Red-Snail archives into PostgreSQL."""
from __future__ import annotations

import sys
from pathlib import Path

from app.db.session import SyncSessionLocal
from app.knowledge.ingestor import ingest_zip_archive

DEFAULT_IMPORTS_DIR = Path("/app/storage/knowledge_imports")


def main(argv: list[str]) -> int:
    targets = [Path(a) for a in argv[1:]] if len(argv) > 1 else sorted(DEFAULT_IMPORTS_DIR.glob("*.zip"))
    if not targets:
        print(f"No .zip archives found in {DEFAULT_IMPORTS_DIR}. Copy archives there first.", file=sys.stderr)
        return 1

    db = SyncSessionLocal()
    try:
        for zpath in targets:
            print(f"Ingesting {zpath.name}...")
            stats = ingest_zip_archive(db, zpath)
            print(
                f"  files={stats.files_scanned} | created={stats.chunks_created} | "
                f"deduped={stats.chunks_deduplicated} | quarantined={stats.skills_quarantined} "
                f"{stats.quarantined_names}"
            )
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
