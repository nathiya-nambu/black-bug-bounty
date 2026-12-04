from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import decode_token, is_access_jti_revoked
from app.db.models import User
from app.db.session import get_async_db

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthContext:
    user: User
    token_jti: str
    token_exp: int


async def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_async_db),
) -> AuthContext:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AppError(
            message="Authentication credentials were not provided.",
            code="not_authenticated",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    payload = decode_token(credentials.credentials, expected_type="access")
    jti = str(payload["jti"])
    if await is_access_jti_revoked(jti):
        raise AppError(
            message="Token has been revoked.",
            code="token_revoked",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise AppError(
            message="Invalid token subject.",
            code="invalid_token",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc

    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise AppError(
            message="User account is inactive or no longer exists.",
            code="inactive_user",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    return AuthContext(user=user, token_jti=jti, token_exp=int(payload["exp"]))


async def get_current_user(auth: AuthContext = Depends(get_auth_context)) -> User:
    return auth.user


def require_roles(*allowed_roles: str) -> Callable[..., User]:
    """Dependency factory enforcing RBAC role allowlists."""

    async def _role_checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise AppError(
                message="You do not have permission to perform this action.",
                code="forbidden",
                status_code=status.HTTP_403_FORBIDDEN,
                details={"required_roles": list(allowed_roles)},
            )
        return user

    return _role_checker
