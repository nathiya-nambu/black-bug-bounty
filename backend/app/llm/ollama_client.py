from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.config import settings

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INJECTION_MARKERS_RE = re.compile(
    r"(?i)(?:<\|/?(?:im_start|im_end|system|assistant|user)\|>|ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt)"
)


class LLMInferenceError(Exception):
    """Raised when local Ollama inference fails, times out, or returns non-JSON output."""

    def __init__(self, code: str, message: str, latency_ms: int = 0) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.latency_ms = latency_ms


@dataclass(frozen=True)
class LLMJsonResponse:
    provider: str
    model_name: str
    parsed_json: dict[str, Any]
    prompt_tokens: int
    completion_tokens: int
    latency_ms: int
    is_local: bool = True


def sanitize_untrusted_text(raw: str | None, *, max_length: int = 4000) -> str:
    """Strips control bytes and neutralizes prompt-injection delimiters in untrusted scanner/target text."""
    if not raw:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", raw)
    cleaned = _INJECTION_MARKERS_RE.sub("[REDACTED_PROMPT_DIRECTIVE]", cleaned)
    cleaned = cleaned.replace("</untrusted_finding_data>", "[/untrusted_finding_data]")
    cleaned = cleaned.strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "... [truncated]"
    return cleaned


def check_ollama_health(
    base_url: str | None = None,
    timeout_seconds: float = 3.0,
) -> dict[str, Any]:
    """Queries Ollama /api/tags to report live connectivity and available local models."""
    url = (base_url or settings.ollama_base_url).rstrip("/")
    start = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            resp = client.get(f"{url}/api/tags")
            resp.raise_for_status()
            payload = resp.json()
        latency_ms = int((time.perf_counter() - start) * 1000)
        models = [
            str(m.get("name"))
            for m in (payload.get("models") or [])
            if isinstance(m, dict) and m.get("name")
        ]
        default_ready = any(
            m == settings.ollama_default_model or m.startswith(f"{settings.ollama_default_model}:")
            for m in models
        )
        return {
            "status": "ok",
            "provider": "ollama",
            "base_url": url,
            "default_model": settings.ollama_default_model,
            "default_model_available": default_ready,
            "installed_models": models,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = int((time.perf_counter() - start) * 1000)
        return {
            "status": "degraded",
            "provider": "ollama",
            "base_url": url,
            "default_model": settings.ollama_default_model,
            "default_model_available": False,
            "installed_models": [],
            "latency_ms": latency_ms,
            "detail": f"ollama_unreachable: {exc.__class__.__name__}",
        }


def call_ollama_json(
    *,
    system_prompt: str,
    user_prompt: str,
    model_name: str | None = None,
    base_url: str | None = None,
    timeout_seconds: float | None = None,
) -> LLMJsonResponse:
    """Calls Ollama /api/chat with strict JSON formatting and low temperature."""
    url = (base_url or settings.ollama_base_url).rstrip("/")
    model = model_name or settings.ollama_default_model
    timeout = timeout_seconds if timeout_seconds is not None else settings.ollama_timeout_seconds

    request_body = {
        "model": model,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.1,
            "num_predict": 512,
        },
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }

    start = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(f"{url}/api/chat", json=request_body)
            resp.raise_for_status()
            data = resp.json()
    except httpx.TimeoutException as exc:
        elapsed = int((time.perf_counter() - start) * 1000)
        raise LLMInferenceError("ollama_timeout", f"Ollama timed out after {timeout}s.", elapsed) from exc
    except httpx.HTTPError as exc:
        elapsed = int((time.perf_counter() - start) * 1000)
        raise LLMInferenceError("ollama_http_error", f"Ollama request failed: {exc}", elapsed) from exc

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    raw_content = str(((data.get("message") or {}).get("content")) or "").strip()
    if not raw_content:
        raise LLMInferenceError("ollama_empty_response", "Ollama returned an empty message.", elapsed_ms)

    try:
        parsed = json.loads(raw_content)
    except json.JSONDecodeError as exc:
        raise LLMInferenceError(
            "ollama_invalid_json",
            f"Ollama returned invalid JSON: {exc.msg}",
            elapsed_ms,
        ) from exc

    if not isinstance(parsed, dict):
        raise LLMInferenceError("ollama_non_object_json", "Expected a JSON object from Ollama.", elapsed_ms)

    prompt_tokens = max(0, int(data.get("prompt_eval_count") or 0))
    completion_tokens = max(0, int(data.get("eval_count") or 0))

    return LLMJsonResponse(
        provider="ollama",
        model_name=model,
        parsed_json=parsed,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        latency_ms=elapsed_ms,
        is_local=True,
    )
