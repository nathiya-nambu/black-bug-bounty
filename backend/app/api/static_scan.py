from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.agents.static_scan import DEFAULT_REPOS_ROOT, VALID_SCANNERS, list_workspace_repos
from app.core.deps import get_current_user
from app.db.models import User

router = APIRouter(prefix="/api/v1/static-scan", tags=["Static Analysis (WF-04)"])


class WorkspaceReposResponse(BaseModel):
    workspace_root: str
    repos: list[str]
    available_scanners: list[str]


@router.get(
    "/repos",
    response_model=WorkspaceReposResponse,
    summary="List authorized local repositories mounted under storage/repos for WF-04 scanning",
)
async def get_workspace_repos(
    _user: User = Depends(get_current_user),
) -> WorkspaceReposResponse:
    return WorkspaceReposResponse(
        workspace_root=str(DEFAULT_REPOS_ROOT),
        repos=list_workspace_repos(),
        available_scanners=list(VALID_SCANNERS),
    )
