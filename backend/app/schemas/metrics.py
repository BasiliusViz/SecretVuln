import uuid
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.models.finding import FindingStatus, Severity

Metric = Literal[
    "count", "total", "opened", "resolved", "overdue", "sla_ratio", "mttr_days", "ai_agreement"
]
GroupBy = Literal[
    "none", "severity", "scanner", "team", "entity", "week", "ai_agent", "ai_model", "cwe_category",
    "status", "rule_id", "cwe",
]
Period = Literal["7d", "30d", "90d", "365d"]


class MetricFilters(BaseModel):
    model_config = {"extra": "forbid"}

    severity: list[Severity] = Field(default_factory=list, max_length=5)
    scanner: str | None = Field(default=None, max_length=100)
    # сужает выборку метрики, а не расширяет: count — открытые из перечисленных
    status: list[FindingStatus] = Field(default_factory=list, max_length=len(FindingStatus))
    # проект вместе с поддеревом
    entity_id: uuid.UUID | None = None
    tag: str | None = Field(default=None, max_length=64)
    # true — только находки из каталога CISA KEV, false — только вне его
    kev: bool | None = None


class MetricQuery(BaseModel):
    """JSON виджета дашборда. Только значения из белых списков — SQL из запроса не собирается."""

    model_config = {"extra": "forbid"}

    metric: Metric
    group_by: GroupBy = "none"
    period: Period = "30d"
    filters: MetricFilters = Field(default_factory=MetricFilters)

    @model_validator(mode="after")
    def _ai_groups(self) -> "MetricQuery":
        if self.group_by in ("ai_agent", "ai_model") and self.metric != "ai_agreement":
            raise ValueError("Группировка по агенту или модели ИИ — только для ai_agreement")
        return self


class MetricRow(BaseModel):
    # значение группы: severity/scanner/id команды или проекта/дата недели; None — «без команды»
    key: str | None
    label: str | None
    value: float | None
    # ai_agreement: сколько выводов учтено; у остальных метрик — None
    count: int | None = None


class MetricResult(BaseModel):
    metric: Metric
    group_by: GroupBy
    period: Period
    rows: list[MetricRow]
