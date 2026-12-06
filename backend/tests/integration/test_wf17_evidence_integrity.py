from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from app.db.models import Asset, Evidence, Finding, Job, Program
from app.db.session import SyncSessionLocal
from app.orchestrator.contracts import AgentInput
from app.orchestrator.workflows import _step_evidence_integrity


TRUSTED_ROOT = Path("/app/storage/artifacts")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_wf17_integrity_scope_and_read_only_behavior(tmp_path):
    TRUSTED_ROOT.mkdir(parents=True, exist_ok=True)

    suffix = uuid.uuid4().hex[:12]
    valid_path = TRUSTED_ROOT / f"wf17-valid-{suffix}.txt"
    tampered_path = TRUSTED_ROOT / f"wf17-tampered-{suffix}.txt"
    missing_path = TRUSTED_ROOT / f"wf17-missing-{suffix}.txt"
    outside_path = tmp_path / f"wf17-outside-{suffix}.txt"

    valid_path.write_bytes(b"integrity-valid")
    tampered_path.write_bytes(b"tampered-content")
    outside_path.write_bytes(b"outside-trusted-root")

    db = SyncSessionLocal()
    program = foreign_program = job = None

    try:
        program = Program(
            name=f"WF17 Test Program {suffix}",
            platform="local_lab",
            authorization_reference=f"WF17-{suffix}",
            authorization_status="verified",
            max_requests_per_second=2,
        )
        foreign_program = Program(
            name=f"WF17 Foreign Program {suffix}",
            platform="local_lab",
            authorization_reference=f"WF17-FOREIGN-{suffix}",
            authorization_status="verified",
            max_requests_per_second=2,
        )
        db.add_all([program, foreign_program])
        db.flush()

        asset = Asset(
            program_id=program.id,
            asset_type="domain",
            normalized_value=f"wf17-{suffix}.example.test",
        )
        foreign_asset = Asset(
            program_id=foreign_program.id,
            asset_type="domain",
            normalized_value=f"wf17-foreign-{suffix}.example.test",
        )
        finding = Finding(
            program_id=program.id,
            asset_id=asset.id,
            fingerprint_hash=_sha256(f"finding-{suffix}".encode()),
            title="WF17 immutability test finding",
            status="needs_review",
            severity="medium",
            confidence=0.75,
            description="Test finding used to verify audit does not mutate it.",
        )
        foreign_finding = Finding(
            program_id=foreign_program.id,
            asset_id=foreign_asset.id,
            fingerprint_hash=_sha256(f"foreign-finding-{suffix}".encode()),
            title="Foreign program finding",
            status="hypothesis",
            severity="low",
            confidence=0.5,
            description="Foreign finding should not be audited.",
        )
        db.add_all([asset, foreign_asset, finding, foreign_finding])
        db.flush()

        evidence_rows = [
            Evidence(
                finding_id=finding.id,
                asset_id=asset.id,
                artifact_type="note",
                storage_path=str(valid_path),
                sha256_hash=_sha256(b"integrity-valid"),
            ),
            Evidence(
                finding_id=finding.id,
                asset_id=asset.id,
                artifact_type="note",
                storage_path=str(tampered_path),
                sha256_hash=_sha256(b"expected-original-content"),
            ),
            Evidence(
                finding_id=finding.id,
                asset_id=asset.id,
                artifact_type="note",
                storage_path=str(missing_path),
                sha256_hash=_sha256(b"missing-content"),
            ),
            Evidence(
                finding_id=finding.id,
                asset_id=asset.id,
                artifact_type="note",
                storage_path=str(outside_path),
                sha256_hash=_sha256(b"outside-trusted-root"),
            ),
            # Foreign program evidence must not appear in this audit.
            Evidence(
                finding_id=foreign_finding.id,
                asset_id=foreign_asset.id,
                artifact_type="note",
                storage_path=str(valid_path),
                sha256_hash=_sha256(b"integrity-valid"),
            ),
        ]
        db.add_all(evidence_rows)

        # Conflicting associations across program boundaries must be excluded.
        conflicting = Evidence(
            finding_id=finding.id,
            asset_id=foreign_asset.id,
            artifact_type="note",
            storage_path=str(valid_path),
            sha256_hash=_sha256(b"integrity-valid"),
        )
        db.add(conflicting)

        job = Job(
            program_id=program.id,
            workflow_code="WF-17",
            status="running",
            approval_status="not_required",
            config={},
            budget_seconds=300,
        )
        db.add(job)
        db.flush()

        before_finding = (
            finding.status,
            finding.severity,
            finding.confidence,
            finding.title,
            finding.description,
        )

        agent_input = AgentInput(
            job_id=str(job.id),
            job_step_id=str(uuid.uuid4()),
            program_id=str(program.id),
            workflow_code="WF-17",
        )

        output = _step_evidence_integrity(db, job, agent_input, None)
        db.flush()
        db.refresh(finding)

        assert output.status == "succeeded"
        assert output.data["program_id"] == str(program.id)
        assert output.data["finding_mutations"] == 0
        assert output.data["total"] == 4
        assert output.data["counts"] == {
            "supported": 1,
            "rejected": 2,
            "inconclusive": 1,
        }

        result_by_path = {
            row["evidence_id"]: row["status"]
            for row in output.data["results"]
        }
        assert result_by_path[str(evidence_rows[0].id)] == "supported"
        assert result_by_path[str(evidence_rows[1].id)] == "rejected"
        assert result_by_path[str(evidence_rows[2].id)] == "inconclusive"
        assert result_by_path[str(evidence_rows[3].id)] == "rejected"

        audited_ids = {row["evidence_id"] for row in output.data["results"]}
        assert str(evidence_rows[4].id) not in audited_ids
        assert str(conflicting.id) not in audited_ids

        after_finding = (
            finding.status,
            finding.severity,
            finding.confidence,
            finding.title,
            finding.description,
        )
        assert after_finding == before_finding

        db.rollback()
    finally:
        db.close()
        for path in (valid_path, tampered_path, missing_path, outside_path):
            path.unlink(missing_ok=True)
