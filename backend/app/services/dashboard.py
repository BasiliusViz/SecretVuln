"""Личный дашборд: набор виджетов пользователя.

Виджет — только настройка отображения: данные берутся из /metrics/aggregate под
правами смотрящего, поэтому сохранённый конфиг доступа не даёт.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import DashboardWidget, User, WidgetWidth

MAX_WIDGETS = 30

_HALF, _FULL = WidgetWidth.half, WidgetWidth.full
# Стандартный набор: (вид, метрика, группировка, период, ширина). Названий нет — их строит UI.
DEFAULT_WIDGETS = (
    ("number", "count", "none", "30d", _HALF),
    ("number", "overdue", "none", "30d", _HALF),
    ("number", "sla_ratio", "none", "30d", _HALF),
    ("number", "mttr_days", "none", "90d", _HALF),
    ("hbar", "count", "severity", "30d", _HALF),
    ("hbar", "total", "status", "30d", _HALF),
    ("line", "opened", "week", "90d", _HALF),
    ("line", "resolved", "week", "90d", _HALF),
    ("hbar", "overdue", "team", "30d", _FULL),
)


async def lock_owner(db: AsyncSession, user_id: uuid.UUID) -> None:
    """Изменения набора одного пользователя — по очереди: лимит и порядок без гонок."""
    await db.execute(select(User.id).where(User.id == user_id).with_for_update(key_share=True))


async def own_widgets(db: AsyncSession, user_id: uuid.UUID) -> list[DashboardWidget]:
    q = (
        select(DashboardWidget)
        .where(DashboardWidget.user_id == user_id)
        .order_by(DashboardWidget.position, DashboardWidget.created_at, DashboardWidget.id)
    )
    return list((await db.scalars(q)).all())
