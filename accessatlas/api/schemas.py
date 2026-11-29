"""Pydantic schemas for the AccessAtlas REST API."""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, Field

from accessatlas.rules.models import Finding

T = TypeVar("T")


class HealthResponse(BaseModel):
    """Health and status metadata for AccessAtlas API."""

    status: str = "healthy"
    version: str = "0.1.0"
    dataset: str = "baseline"
    identities_count: int = 0
    findings_count: int = 0
    snapshot_date: str = "2026-10-12"


class DatasetInfo(BaseModel):
    """Summary of one dataset the API can serve (see GET /datasets)."""

    id: str
    name: str
    identities_count: int = 0
    findings_count: int = 0
    evaluation_available: bool = False


class IdentityItem(BaseModel):
    """Summary of a resolved identity."""

    identity_id: str
    identity_kind: str
    ad_account_id: str | None = None
    aws_user_id: str | None = None
    okta_id: str | None = None
    overall_effective_tier: int | None = None
    ad_effective_tier: int | None = None
    aws_effective_tier: int | None = None
    okta_tier: int | None = None
    findings_count: int = 0


class IdentityDetail(IdentityItem):
    """Detailed view of an identity including grant paths and findings."""

    overall_grant_path: str | None = None
    hidden_escalation: bool = False
    findings: list[Finding] = Field(default_factory=list)


class PaginatedResponse(BaseModel, Generic[T]):
    """Generic paginated wrapper for API responses."""

    items: list[T]
    total: int
    page: int
    size: int
    pages: int


class ScenarioMetricItem(BaseModel):
    """Metric item for scenario evaluation."""

    scenario: str
    covered: bool
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float
    notes: str = ""


class TrapMetricItem(BaseModel):
    """Metric item for trap scenario evaluation."""

    scenario: str
    total_traps: int
    flagged_traps: int
    false_alarm_rate: float
    has_firing_rule: bool
    notes: str = ""


class EvaluationResponse(BaseModel):
    """Evaluation summary response across scenarios and traps.

    When the selected dataset has no ground-truth labels, ``available`` is False,
    ``message`` explains why, and the metric fields are empty.
    """

    dataset: str = "baseline"
    available: bool = True
    message: str | None = None
    split: str
    total_identities: int = 0
    total_findings: int = 0
    findings_by_rule: dict[str, int] = Field(default_factory=dict)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    scenarios: dict[str, ScenarioMetricItem] = Field(default_factory=dict)
    traps: dict[str, TrapMetricItem] = Field(default_factory=dict)
    ml_comparison: dict[str, Any] | None = None


class FindingExplainResponse(BaseModel):
    """Plain-English LLM explanation of a security finding."""

    finding_id: str
    explanation: str
    model: str
    generated_by: str = "ollama"
    available: bool
