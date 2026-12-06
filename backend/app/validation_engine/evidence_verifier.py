from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ArtifactVerification:
    status: str
    sha256: str | None
    message: str


def verify_artifact(
    storage_path: str,
    expected_sha256: str,
    trusted_root: str | Path,
) -> ArtifactVerification:
    """
    Verify evidence artifact integrity without assessing vulnerability validity.

    The artifact must exist inside trusted_root and must not be a symlink.
    """
    root = Path(trusted_root).resolve()
    candidate = Path(storage_path)

    if not candidate.is_absolute():
        candidate = root / candidate

    # Reject symlinks in the supplied path before resolving it.
    current = candidate
    while current != current.parent:
        if current.is_symlink():
            return ArtifactVerification(
                "rejected", None, "Symlink paths are not permitted."
            )
        current = current.parent

    resolved = candidate.resolve(strict=False)

    try:
        resolved.relative_to(root)
    except ValueError:
        return ArtifactVerification(
            "rejected", None, "Artifact path is outside the trusted root."
        )

    if not resolved.is_file():
        return ArtifactVerification(
            "inconclusive", None, "Artifact file is missing or not a regular file."
        )

    try:
        content = resolved.read_bytes()
    except OSError:
        return ArtifactVerification(
            "inconclusive", None, "Artifact could not be read."
        )

    actual_sha256 = hashlib.sha256(content).hexdigest()

    if (
        len(expected_sha256) != 64
        or any(ch not in "0123456789abcdefABCDEF" for ch in expected_sha256)
    ):
        return ArtifactVerification(
            "rejected", actual_sha256, "Expected SHA-256 digest is malformed."
        )

    if actual_sha256.lower() != expected_sha256.lower():
        return ArtifactVerification(
            "rejected", actual_sha256, "SHA-256 digest mismatch."
        )

    return ArtifactVerification(
        "supported",
        actual_sha256,
        "Artifact exists within trusted root and SHA-256 matches.",
    )
