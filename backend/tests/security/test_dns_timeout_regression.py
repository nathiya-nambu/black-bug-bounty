from __future__ import annotations

import threading
import time

import pytest

from app.scope_engine import dns_ssrf


def test_resolve_hostname_timeout_returns_without_executor_context_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    release_lookup = threading.Event()

    def blocked_getaddrinfo(*args, **kwargs):
        release_lookup.wait(timeout=2)
        return []

    monkeypatch.setattr(dns_ssrf.socket, "getaddrinfo", blocked_getaddrinfo)
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError, match="DNS lookup timed out"):
            dns_ssrf.resolve_hostname("slow.example.test", timeout_seconds=0.05)
        assert time.monotonic() - started < 0.5
    finally:
        release_lookup.set()
