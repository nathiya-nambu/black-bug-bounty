from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings

_PREFIX = "fernet:v1:"


def _fernet() -> Fernet:
    key = settings.wf11_credential_encryption_key
    if not key:
        raise ValueError("WF-11 credential encryption key is not configured.")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise ValueError("WF-11 credential encryption key must be a valid Fernet key.") from exc


def encrypt_wf11_credentials(config: dict) -> dict:
    result = dict(config)
    if not any(result.get(key) is not None for key in ("user_a_headers", "user_b_headers")):
        return result
    cipher = _fernet()
    for key in ("user_a_headers", "user_b_headers"):
        headers = result.get(key)
        if headers is None:
            continue
        if not isinstance(headers, dict):
            raise ValueError(f"{key} must be a JSON object.")
        encrypted = {}
        for name, value in headers.items():
            if not isinstance(name, str) or not name or not isinstance(value, str) or not value:
                raise ValueError(f"{key} must contain non-empty string header names and values.")
            encrypted[name] = _PREFIX + cipher.encrypt(value.encode("utf-8")).decode("ascii")
        result[key] = encrypted
    return result


def decrypt_wf11_credentials(config: dict) -> dict:
    result = dict(config)
    if not any(result.get(key) is not None for key in ("user_a_headers", "user_b_headers")):
        return result
    cipher = _fernet()
    for key in ("user_a_headers", "user_b_headers"):
        headers = result.get(key)
        if headers is None:
            continue
        if not isinstance(headers, dict):
            raise ValueError(f"{key} must be a JSON object.")
        decrypted = {}
        for name, value in headers.items():
            if not isinstance(value, str) or not value.startswith(_PREFIX):
                raise ValueError("WF-11 contains legacy plaintext or malformed credentials; recreate the job.")
            try:
                decrypted[name] = cipher.decrypt(value[len(_PREFIX):].encode("ascii")).decode("utf-8")
            except (InvalidToken, UnicodeEncodeError, ValueError) as exc:
                raise ValueError("WF-11 credential decryption failed; verify encryption key configuration.") from exc
        result[key] = decrypted
    return result
