from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

import email_validator
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import validate_password_strength

# Permit self-hosted/lab .local and .test domains while retaining strict RFC email syntax checks
for _allowed_internal_tld in ("local", "test"):
    if _allowed_internal_tld in email_validator.SPECIAL_USE_DOMAIN_NAMES:
        email_validator.SPECIAL_USE_DOMAIN_NAMES.remove(_allowed_internal_tld)

UserRole = Literal["admin", "analyst", "viewer"]


class BootstrapAdminRequest(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def _check_password(cls, value: str) -> str:
        return validate_password_strength(value)


class CreateUserRequest(BootstrapAdminRequest):
    role: UserRole = "analyst"


class UpdateUserStatusRequest(BaseModel):
    is_active: bool


class LoginRequest(BaseModel):
    identifier: str = Field(
        min_length=3,
        max_length=255,
        description="Username or email address",
    )
    password: str = Field(min_length=1, max_length=128)


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=20)


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    username: str
    role: UserRole
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class TokenPairResponse(BaseModel):
    token_type: Literal["bearer"] = "bearer"
    access_token: str
    refresh_token: str
    expires_in_seconds: int
    user: UserResponse


class MessageResponse(BaseModel):
    status: Literal["ok"] = "ok"
    message: str


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str | None
    source_ip: str | None
    details: dict[str, Any]
    created_at: datetime
