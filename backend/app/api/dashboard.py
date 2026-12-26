"""Виджеты личного дашборда. Работает только владелец: чужой виджет — 404,
в том числе для суперпользователя. Данные виджетов — POST /metrics/aggregate."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import Principal, not_found, require_permission
from app.db.session import get_db
from app.models import DashboardWidget, Entity
from app.schemas.dashboard import (
    WidgetConfig,
    WidgetCreate,
    WidgetOrder,
    WidgetRead,
    WidgetUpdate,
)
from app.schemas.metrics import MetricFilters
from app.services import audit
from app.services.dashboard import DEFAULT_WIDGETS, MAX_WIDGETS, lock_owner, own_widgets

router = APIRouter(prefix="/api/v1/dashboard/widgets", tags=["dashboard"])

_reader = require_permission("finding", "read")


def _target(widget: DashboardWidget):
    return ("dashboard_widget", widget.id, widget.title)


async def _check_project(db: AsyncSession, principal: Principal, filters: MetricFilters) -> None:
    if filters.entity_id:
        entity = await db.get(Entity, filters.entity_id)
        if entity is None or not principal.access.can_see(entity):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Проект не найден")


async def _own(db: AsyncSession, principal: Principal, widget_id: uuid.UUID) -> DashboardWidget:
    widget = await db.get(DashboardWidget, widget_id)
    if widget is None or widget.user_id != principal.user.id:
        raise not_found("Виджет")
    return widget


def _dump(config: WidgetConfig) -> dict:
    return config.model_dump(mode="json", exclude_defaults=False, exclude_none=True)


@router.get("", response_model=list[WidgetRead])
async def list_widgets(
    principal: Principal = Depends(_reader), db: AsyncSession = Depends(get_db)
):
    return await own_widgets(db, principal.user.id)


@router.post("", response_model=WidgetRead, status_code=status.HTTP_201_CREATED)
async def create_widget(
    data: WidgetCreate,
    request: Request,
    principal: Principal = Depends(_reader),
    db: AsyncSession = Depends(get_db),
):
    await _check_project(db, principal, data.config.filters)
    await lock_owner(db, principal.user.id)
    widgets = await own_widgets(db, principal.user.id)
    if len(widgets) >= MAX_WIDGETS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Не больше {MAX_WIDGETS} виджетов")
    widget = DashboardWidget(
        id=uuid.uuid4(),
        user_id=principal.user.id,
        title=data.title,
        config=_dump(data.config),
        width=data.width,
        position=widgets[-1].position + 1 if widgets else 0,
    )
    db.add(widget)
    audit.record_audit(
        db, principal.user, audit.DASHBOARD_WIDGET_CREATE,
        target=_target(widget),
        changes=audit.snapshot(widget, audit.FIELDS["dashboard_widget"]),
        ip=audit.client_ip(request),
    )
    await db.commit()
    await db.refresh(widget)
    return widget


@router.post("/defaults", response_model=list[WidgetRead], status_code=status.HTTP_201_CREATED)
async def create_default_widgets(
    request: Request,
    principal: Principal = Depends(_reader),
    db: AsyncSession = Depends(get_db),
):
    """Стандартный набор — только когда своих виджетов ещё нет."""
    await lock_owner(db, principal.user.id)
    if await own_widgets(db, principal.user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Виджеты уже настроены")
    for position, (chart_type, metric, group_by, period, width) in enumerate(DEFAULT_WIDGETS):
        config = WidgetConfig(
            chart_type=chart_type, metric=metric, group_by=group_by, period=period
        )
        db.add(DashboardWidget(
            user_id=principal.user.id, config=_dump(config), position=position, width=width
        ))
    audit.record_audit(
        db, principal.user, audit.DASHBOARD_WIDGET_DEFAULTS, ip=audit.client_ip(request)
    )
    await db.commit()
    return await own_widgets(db, principal.user.id)


@router.put("/order", response_model=list[WidgetRead])
async def reorder_widgets(
    data: WidgetOrder,
    request: Request,
    principal: Principal = Depends(_reader),
    db: AsyncSession = Depends(get_db),
):
    await lock_owner(db, principal.user.id)
    widgets = {w.id: w for w in await own_widgets(db, principal.user.id)}
    if len(data.ids) != len(widgets) or set(data.ids) != widgets.keys():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Нужен полный список своих виджетов без повторов",
        )
    for position, widget_id in enumerate(data.ids):
        widgets[widget_id].position = position
    audit.record_audit(
        db, principal.user, audit.DASHBOARD_WIDGET_REORDER, ip=audit.client_ip(request)
    )
    await db.commit()
    return await own_widgets(db, principal.user.id)


@router.patch("/{widget_id}", response_model=WidgetRead)
async def update_widget(
    widget_id: uuid.UUID,
    data: WidgetUpdate,
    request: Request,
    principal: Principal = Depends(_reader),
    db: AsyncSession = Depends(get_db),
):
    await lock_owner(db, principal.user.id)
    widget = await _own(db, principal, widget_id)
    before = audit.snapshot(widget, audit.FIELDS["dashboard_widget"])
    if "title" in data.model_fields_set:
        widget.title = data.title
    if data.config is not None:
        await _check_project(db, principal, data.config.filters)
        widget.config = _dump(data.config)
    if data.width is not None:
        widget.width = data.width
    changes = audit.diff(
        before, audit.snapshot(widget, audit.FIELDS["dashboard_widget"]),
        audit.FIELDS["dashboard_widget"],
    )
    if changes:
        audit.record_audit(
            db, principal.user, audit.DASHBOARD_WIDGET_UPDATE,
            target=_target(widget), changes=changes, ip=audit.client_ip(request),
        )
        await db.commit()
        await db.refresh(widget)
    return widget


@router.delete("/{widget_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_widget(
    widget_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(_reader),
    db: AsyncSession = Depends(get_db),
) -> Response:
    await lock_owner(db, principal.user.id)
    widget = await _own(db, principal, widget_id)
    audit.record_audit(
        db, principal.user, audit.DASHBOARD_WIDGET_DELETE,
        target=_target(widget),
        changes=audit.snapshot(widget, audit.FIELDS["dashboard_widget"]),
        ip=audit.client_ip(request),
    )
    await db.delete(widget)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
