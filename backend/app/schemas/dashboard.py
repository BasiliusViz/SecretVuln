import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.models.dashboard_widget import WidgetWidth
from app.schemas.metrics import MetricQuery

ChartType = Literal["number", "bar", "hbar", "line", "pie", "table"]

# Метрики-количества: только их доли складываются в целое (круговая диаграмма)
ADDITIVE = ("count", "total", "opened", "resolved", "overdue")


def chart_types(metric: str, group_by: str) -> tuple[str, ...]:
    """Какие графики имеют смысл для пары «метрика, группировка» (то же в UI)."""
    if group_by == "none":
        return ("number",)
    if group_by == "week":
        return ("line", "bar", "table")
    return ("bar", "hbar", "pie", "table") if metric in ADDITIVE else ("bar", "hbar", "table")


class WidgetConfig(MetricQuery):
    chart_type: ChartType

    @model_validator(mode="after")
    def _compatible(self) -> "WidgetConfig":
        if self.chart_type not in chart_types(self.metric, self.group_by):
            raise ValueError("Такой вид графика не подходит к выбранным метрике и группировке")
        return self


def _title(value: str | None) -> str | None:
    return (value or "").strip() or None


class WidgetCreate(BaseModel):
    model_config = {"extra": "forbid"}

    title: str | None = Field(default=None, max_length=200)
    config: WidgetConfig
    width: WidgetWidth = WidgetWidth.half

    _blank = field_validator("title")(_title)


class WidgetUpdate(BaseModel):
    """Только переданные поля; `title: null` возвращает автоматическое название."""

    model_config = {"extra": "forbid"}

    title: str | None = Field(default=None, max_length=200)
    config: WidgetConfig | None = None
    width: WidgetWidth | None = None

    _blank = field_validator("title")(_title)

    @model_validator(mode="after")
    def _not_null(self) -> "WidgetUpdate":
        for name in ("config", "width"):
            if name in self.model_fields_set and getattr(self, name) is None:
                raise ValueError(f"Поле {name} не может быть пустым")
        return self


class WidgetOrder(BaseModel):
    model_config = {"extra": "forbid"}

    ids: list[uuid.UUID] = Field(max_length=100)


class WidgetRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    title: str | None
    config: WidgetConfig
    position: int
    width: WidgetWidth
    created_at: datetime
    updated_at: datetime
