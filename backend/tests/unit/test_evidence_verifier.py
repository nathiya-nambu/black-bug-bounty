import hashlib

from app.validation_engine.evidence_verifier import verify_artifact


def test_valid_artifact_hash_matches(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    artifact = root / "evidence.json"
    content = b'{"evidence": "safe"}'
    artifact.write_bytes(content)

    result = verify_artifact(
        str(artifact),
        hashlib.sha256(content).hexdigest(),
        root,
    )

    assert result.status == "supported"
    assert result.sha256 == hashlib.sha256(content).hexdigest()


def test_modified_artifact_is_rejected(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    artifact = root / "evidence.json"
    artifact.write_bytes(b"modified")

    result = verify_artifact(str(artifact), hashlib.sha256(b"original").hexdigest(), root)

    assert result.status == "rejected"
    assert "mismatch" in result.message.lower()


def test_missing_artifact_is_inconclusive(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()

    result = verify_artifact(str(root / "missing.json"), "a" * 64, root)

    assert result.status == "inconclusive"


def test_path_outside_trusted_root_is_rejected(tmp_path):
    root = tmp_path / "artifacts"
    outside = tmp_path / "outside.json"
    root.mkdir()
    outside.write_bytes(b"secret")

    result = verify_artifact(str(outside), hashlib.sha256(b"secret").hexdigest(), root)

    assert result.status == "rejected"


def test_malformed_digest_is_rejected(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    artifact = root / "evidence.json"
    artifact.write_bytes(b"evidence")

    result = verify_artifact(str(artifact), "not-a-digest", root)

    assert result.status == "rejected"


def test_symlink_artifact_is_rejected(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    real_file = root / "real.json"
    real_file.write_bytes(b"evidence")
    link = root / "link.json"
    link.symlink_to(real_file)

    result = verify_artifact(str(link), hashlib.sha256(b"evidence").hexdigest(), root)

    assert result.status == "rejected"
