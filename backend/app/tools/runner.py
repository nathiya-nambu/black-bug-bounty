from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_ALLOWLIST_PATH = Path("/app/configs/tool_allowlist.yaml")
_FORBIDDEN_ARG_CHARS = ("\x00", "\r", "\n")


class ToolSandboxError(Exception):
    """Raised when a tool invocation violates allowlist, flag, or sandbox rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    binary: str
    category: str
    execution_mode: str
    requires_human_approval: bool
    max_timeout_seconds: int
    allowed_flags: frozenset[str]
    description: str


@dataclass(frozen=True)
class ToolAllowlist:
    version: str
    default_max_timeout: int
    default_max_output_bytes: int
    tools: dict[str, ToolPolicy] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolExecutionResult:
    tool_name: str
    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    stdout_sha256: str
    duration_ms: int
    truncated: bool = False


def load_tool_allowlist(path: Path | None = None) -> ToolAllowlist:
    """Loads and validates configs/tool_allowlist.yaml (fail-closed if missing or malformed)."""
    target_path = path or DEFAULT_ALLOWLIST_PATH
    if not target_path.exists():
        # Fallback for host-side runs outside Docker
        fallback = Path("configs/tool_allowlist.yaml")
        if fallback.exists():
            target_path = fallback
        else:
            raise ToolSandboxError(
                "allowlist_missing",
                f"Tool allowlist file not found at '{target_path}'.",
            )

    raw = yaml.safe_load(target_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "tools" not in raw:
        raise ToolSandboxError("allowlist_invalid", "Tool allowlist YAML is malformed.")

    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise ToolSandboxError("allowlist_invalid", "Tool allowlist defaults must be a mapping.")
    try:
        default_timeout = int(defaults.get("max_timeout_seconds", 120))
        default_max_bytes = int(defaults.get("max_output_bytes", 5_242_880))
        if default_timeout < 1 or default_max_bytes < 1024:
            raise ValueError("invalid defaults")
    except (TypeError, ValueError) as exc:
        raise ToolSandboxError("allowlist_invalid", "Tool allowlist defaults are invalid.") from exc

    tools: dict[str, ToolPolicy] = {}
    raw_tools = raw.get("tools")
    if not isinstance(raw_tools, dict) or not raw_tools:
        raise ToolSandboxError("allowlist_invalid", "Tool allowlist must contain a non-empty tools mapping.")

    for name, cfg in raw_tools.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(cfg, dict):
            raise ToolSandboxError(
                "allowlist_invalid",
                "Every allowlist entry must have a non-empty name and a mapping configuration.",
            )
        try:
            binary = cfg["binary"]
            max_timeout = int(cfg.get("max_timeout_seconds", default_timeout))
            allowed_flags = cfg.get("allowed_flags") or []
            if (
                not isinstance(binary, str)
                or not binary.strip()
                or max_timeout < 1
                or not isinstance(allowed_flags, list)
                or any(not isinstance(flag, str) or not flag.startswith("-") for flag in allowed_flags)
            ):
                raise ValueError("invalid binary, timeout, or flags")
            tools[name] = ToolPolicy(
                name=name,
                binary=binary,
                category=str(cfg.get("category", "static_analysis")),
                execution_mode=str(cfg.get("execution_mode", "static_analysis")),
                requires_human_approval=bool(cfg.get("requires_human_approval", True)),
                max_timeout_seconds=max_timeout,
                allowed_flags=frozenset(allowed_flags),
                description=str(cfg.get("description", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolSandboxError(
                "allowlist_invalid",
                f"Malformed policy for tool '{name}'; refusing to partially load allowlist.",
            ) from exc

    return ToolAllowlist(
        version=str(raw.get("version", "1.0")),
        default_max_timeout=default_timeout,
        default_max_output_bytes=default_max_bytes,
        tools=tools,
    )


def validate_tool_invocation(
    allowlist: ToolAllowlist,
    tool_name: str,
    args: list[str],
    *,
    human_approved: bool = False,
    timeout_seconds: int | None = None,
) -> tuple[ToolPolicy, list[str], int]:
    """Validates tool name, approval gate, flags, argument characters, and timeout ceiling."""
    policy = allowlist.tools.get(tool_name)
    if policy is None:
        raise ToolSandboxError(
            "tool_not_allowlisted",
            f"Tool '{tool_name}' is not in the allowlist (fail-closed).",
        )

    if policy.requires_human_approval and not human_approved:
        raise ToolSandboxError(
            "tool_approval_required",
            f"Tool '{tool_name}' requires explicit human approval before execution.",
        )

    sanitized_args: list[str] = []
    for arg in args:
        if not isinstance(arg, str) or any(ch in arg for ch in _FORBIDDEN_ARG_CHARS):
            raise ToolSandboxError(
                "unsafe_argument",
                "Tool argument contains forbidden control characters or newlines.",
            )
        if arg.startswith("-"):
            flag_key = arg.split("=", 1)[0]
            if arg not in policy.allowed_flags and flag_key not in policy.allowed_flags:
                raise ToolSandboxError(
                    "flag_not_allowlisted",
                    f"Flag '{arg}' is not permitted for tool '{tool_name}'.",
                )
        sanitized_args.append(arg)

    effective_timeout = (
        min(timeout_seconds, policy.max_timeout_seconds)
        if timeout_seconds is not None and timeout_seconds > 0
        else policy.max_timeout_seconds
    )

    return policy, [policy.binary, *sanitized_args], effective_timeout


def run_sandboxed_tool(
    tool_name: str,
    args: list[str],
    *,
    allowlist: ToolAllowlist | None = None,
    human_approved: bool = False,
    timeout_seconds: int | None = None,
    cwd: Path | None = None,
) -> ToolExecutionResult:
    """Executes an allowlisted binary with shell=False, stripped environment, and bounded output."""
    al = allowlist or load_tool_allowlist()
    policy, argv, effective_timeout = validate_tool_invocation(
        al,
        tool_name,
        args,
        human_approved=human_approved,
        timeout_seconds=timeout_seconds,
    )

    resolved_binary = shutil.which(policy.binary)
    if resolved_binary is None:
        raise ToolSandboxError(
            "tool_binary_not_installed",
            f"Allowlisted binary '{policy.binary}' is not installed in this container.",
        )
    argv[0] = resolved_binary

    # Minimal environment: never leak JWT_SECRET_KEY, DATABASE_URL, or REDIS_PASSWORD to child tools
    safe_env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }

    start = time.perf_counter()
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            cwd=str(cwd) if cwd else None,
            env=safe_env,
            timeout=effective_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolSandboxError(
            "tool_timeout",
            f"Tool '{tool_name}' exceeded its {effective_timeout}s timeout and was terminated.",
        ) from exc

    duration_ms = int((time.perf_counter() - start) * 1000)
    cap = al.default_max_output_bytes

    raw_stdout = completed.stdout or b""
    raw_stderr = completed.stderr or b""
    truncated = len(raw_stdout) > cap or len(raw_stderr) > cap

    stdout_bytes = raw_stdout[:cap]
    stderr_bytes = raw_stderr[:cap]
    digest = hashlib.sha256(stdout_bytes).hexdigest()

    return ToolExecutionResult(
        tool_name=tool_name,
        command=argv,
        exit_code=completed.returncode,
        stdout=stdout_bytes.decode("utf-8", errors="replace"),
        stderr=stderr_bytes.decode("utf-8", errors="replace"),
        stdout_sha256=digest,
        duration_ms=duration_ms,
        truncated=truncated,
    )


def save_artifact_bytes(
    program_id: str,
    content: bytes,
    *,
    extension: str = "json",
    base_dir: Path = Path("/app/storage/artifacts"),
) -> tuple[str, str]:
    """Persists raw evidence bytes under storage/artifacts/<program_id>/<sha256>.<ext>."""
    # Treat identifiers as one safe path component; callers may supply DB UUIDs
    # or parser/test IDs, but never arbitrary filesystem paths.
    identifier = str(program_id)
    if (
        not identifier
        or identifier in {".", ".."}
        or len(identifier) > 64
        or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for ch in identifier)
    ):
        raise ToolSandboxError(
            "unsafe_artifact_namespace",
            "Artifact namespace must be a simple alphanumeric identifier.",
        )

    digest = hashlib.sha256(content).hexdigest()
    safe_ext = "".join(ch for ch in extension.lower() if ch.isalnum()) or "dat"
    root = base_dir.resolve()
    target_dir = (root / identifier).resolve()
    try:
        target_dir.relative_to(root)
    except ValueError as exc:
        raise ToolSandboxError(
            "unsafe_artifact_namespace",
            "Artifact namespace resolved outside the trusted artifact root.",
        ) from exc

    # Reject a pre-existing symlink namespace before mkdir/write; resolving the
    # path alone would otherwise accept a symlink that points back inside root.
    if (root / identifier).is_symlink():
        raise ToolSandboxError(
            "unsafe_artifact_namespace",
            "Artifact namespace may not be a symlink.",
        )
    target_dir.mkdir(parents=True, exist_ok=True)
    if target_dir.is_symlink() or target_dir.resolve() != (root / identifier).resolve():
        raise ToolSandboxError(
            "unsafe_artifact_namespace",
            "Artifact namespace may not be a symlink.",
        )
    artifact_path = target_dir / f"{digest}.{safe_ext}"
    # Do not follow a pre-planted symlink at the content-addressed filename.
    if artifact_path.is_symlink():
        raise ToolSandboxError(
            "unsafe_artifact_path",
            "Artifact destination may not be a symlink.",
        )
    if not artifact_path.exists():
        try:
            # Exclusive create avoids following an existing path and prevents
            # two writers from truncating/replacing one another's evidence.
            with artifact_path.open("xb") as handle:
                handle.write(content)
        except FileExistsError:
            pass
    if artifact_path.is_symlink() or not artifact_path.is_file():
        raise ToolSandboxError(
            "unsafe_artifact_path",
            "Artifact destination is not a regular file.",
        )
    if hashlib.sha256(artifact_path.read_bytes()).hexdigest() != digest:
        raise ToolSandboxError(
            "artifact_integrity_mismatch",
            "Existing content-addressed artifact failed SHA-256 verification.",
        )
    return str(artifact_path), digest
