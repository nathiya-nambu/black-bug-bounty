from __future__ import annotations

from app.orchestrator.celery_app import celery_app
from app.orchestrator.recovery import (
    PermanentWorkflowError,
    TransientWorkflowError,
    classify_failure,
)
from app.orchestrator.workflows import WORKFLOW_REGISTRY


def test_celery_enforces_json_only_serialization_no_pickle() -> None:
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert celery_app.conf.accept_content == ["json"]
    assert celery_app.conf.task_acks_late is True
    assert celery_app.conf.worker_prefetch_multiplier == 1


def test_agent_12_classifies_permanent_errors_with_zero_retries() -> None:
    decision = classify_failure(
        PermanentWorkflowError("scope_denied", "Target is excluded."),
        current_retry_count=0,
        max_retries=3,
    )
    assert decision.should_retry is False
    assert decision.backoff_seconds == 0
    assert decision.category == "permanent"
    assert decision.error_code == "scope_denied"
    assert "verified" in decision.remediation


def test_agent_12_applies_exponential_backoff_and_prevents_infinite_loops() -> None:
    err = TransientWorkflowError("dns_timeout", "Resolver timed out")

    d0 = classify_failure(err, current_retry_count=0, max_retries=3)
    d1 = classify_failure(err, current_retry_count=1, max_retries=3)
    d2 = classify_failure(err, current_retry_count=2, max_retries=3)
    d3 = classify_failure(err, current_retry_count=3, max_retries=3)

    assert d0.should_retry is True and d0.backoff_seconds == 2
    assert d1.should_retry is True and d1.backoff_seconds == 4
    assert d2.should_retry is True and d2.backoff_seconds == 8
    assert d3.should_retry is False and d3.category == "retry_exhausted"


def test_workflow_registry_enforces_approval_on_active_workflows() -> None:
    assert WORKFLOW_REGISTRY["WF-01"].requires_human_approval is False
    assert WORKFLOW_REGISTRY["WF-06"].requires_human_approval is True
    assert WORKFLOW_REGISTRY["WF-10"].requires_target is False
