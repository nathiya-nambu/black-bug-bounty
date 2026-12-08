from pathlib import Path

import pytest

from app.tools.runner import ToolSandboxError, save_artifact_bytes


@pytest.mark.parametrize("program_id", ["../escape", "../../tmp", ".", "..", "id/child", ""])
def test_artifact_namespace_rejects_path_components(program_id: str, tmp_path: Path) -> None:
    with pytest.raises(ToolSandboxError) as exc:
        save_artifact_bytes(program_id, b"evidence", base_dir=tmp_path)
    assert exc.value.code == "unsafe_artifact_namespace"


def test_artifact_namespace_rejects_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "program").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ToolSandboxError) as exc:
        save_artifact_bytes("program", b"evidence", base_dir=root)
    assert exc.value.code == "unsafe_artifact_namespace"


def test_artifact_destination_symlink_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    namespace = root / "program"
    namespace.mkdir()
    content = b"secret evidence"
    digest = __import__("hashlib").sha256(content).hexdigest()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"do not overwrite")
    (namespace / f"{digest}.json").symlink_to(outside)

    with pytest.raises(ToolSandboxError) as exc:
        save_artifact_bytes("program", content, base_dir=root)
    assert exc.value.code == "unsafe_artifact_path"
    assert outside.read_bytes() == b"do not overwrite"


def test_artifact_namespace_rejects_symlink_to_inside_root(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "real").mkdir()
    (root / "alias").symlink_to(root / "real", target_is_directory=True)

    with pytest.raises(ToolSandboxError) as exc:
        save_artifact_bytes("alias", b"evidence", base_dir=root)
    assert exc.value.code == "unsafe_artifact_namespace"
