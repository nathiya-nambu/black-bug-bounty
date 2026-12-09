from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from app.core import wf11_credentials


def test_wf11_credentials_are_encrypted_and_round_trip(monkeypatch):
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", Fernet.generate_key().decode())
    original = {
        "user_a_headers": {"Authorization": "Bearer alpha-secret"},
        "user_b_headers": {"Cookie": "session=beta-secret"},
        "candidate_urls": ["https://authorized.example.test/profile"],
    }
    stored = wf11_credentials.encrypt_wf11_credentials(original)
    assert stored["user_a_headers"]["Authorization"].startswith("fernet:v1:")
    assert "alpha-secret" not in str(stored) and "beta-secret" not in str(stored)
    assert stored != original
    assert wf11_credentials.decrypt_wf11_credentials(stored) == original


def test_wf11_credentials_fail_closed_without_key(monkeypatch):
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", "")
    with pytest.raises(ValueError, match="not configured"):
        wf11_credentials.encrypt_wf11_credentials({"user_a_headers": {"Authorization": "secret"}})


def test_wf11_credentials_reject_legacy_plaintext(monkeypatch):
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", Fernet.generate_key().decode())
    with pytest.raises(ValueError, match="legacy plaintext"):
        wf11_credentials.decrypt_wf11_credentials({"user_a_headers": {"Authorization": "Bearer legacy"}})


def test_wf11_credentials_reject_wrong_key(monkeypatch):
    first = Fernet.generate_key().decode()
    second = Fernet.generate_key().decode()
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", first)
    stored = wf11_credentials.encrypt_wf11_credentials({"user_a_headers": {"Authorization": "secret"}})
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", second)
    with pytest.raises(ValueError, match="decryption failed"):
        wf11_credentials.decrypt_wf11_credentials(stored)


def test_noncredential_wf11_config_does_not_require_key(monkeypatch):
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", "")
    config = {"candidate_urls": ["https://authorized.example.test"]}
    assert wf11_credentials.encrypt_wf11_credentials(config) == config


def test_decrypt_without_auth_headers_does_not_require_key(monkeypatch):
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", "")
    config = {"candidate_urls": ["https://authorized.example.test"]}
    assert wf11_credentials.decrypt_wf11_credentials(config) == config
