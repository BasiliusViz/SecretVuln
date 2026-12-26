"""Личный дашборд: права, чужой виджет, валидация конфига, порядок, лимит, новые группировки."""

import uuid

import pytest
from sqlalchemy import select

from app.models import AuditLog
from app.models.finding import FindingStatus, Severity
from app.services.dashboard import DEFAULT_WIDGETS, MAX_WIDGETS
from tests.factories import make_entity, make_finding

URL = "/api/v1/dashboard/widgets"
METRICS = "/api/v1/metrics/aggregate"
NUMBER = {"chart_type": "number", "metric": "count"}


async def _create(client, headers, config=NUMBER, **body):
    r = await client.post(URL, json={"config": config, **body}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


async def test_crud_and_audit(client, developer, db):
    _, h = developer
    widget = await _create(client, h, title="  Мои  ")
    assert widget["title"] == "Мои" and widget["width"] == "half"
    assert widget["config"]["group_by"] == "none" and widget["config"]["period"] == "30d"

    url = f"{URL}/{widget['id']}"
    config = {"chart_type": "hbar", "metric": "total", "group_by": "status"}
    r = await client.patch(url, json={"title": None, "width": "full", "config": config}, headers=h)
    assert r.status_code == 200, r.text
    assert (r.json()["title"], r.json()["width"], r.json()["config"]["metric"]) == (None, "full", "total")
    # только название и ширина — конфиг не сбрасывается
    r = await client.patch(url, json={"title": "x"}, headers=h)
    assert r.json()["config"]["group_by"] == "status" and r.json()["width"] == "full"

    assert (await client.delete(url, headers=h)).status_code == 204
    assert (await client.get(URL, headers=h)).json() == []
    rows = (await db.scalars(select(AuditLog).order_by(AuditLog.created_at))).all()
    assert [a.action for a in rows] == [
        "dashboard_widget.create", "dashboard_widget.update",
        "dashboard_widget.update", "dashboard_widget.delete",
    ]
    assert all(a.entity_id is None for a in rows)
    assert rows[1].changes["width"] == ["half", "full"]


async def test_foreign_widget_is_not_found_even_for_superuser(client, developer, admin):
    _, dev = developer
    _, root = admin
    widget = await _create(client, dev)
    url = f"{URL}/{widget['id']}"
    assert (await client.patch(url, json={"title": "чужое"}, headers=root)).status_code == 404
    assert (await client.delete(url, headers=root)).status_code == 404
    assert (await client.get(URL, headers=root)).json() == []
    order = {"ids": [widget["id"]]}
    assert (await client.put(f"{URL}/order", json=order, headers=root)).status_code == 422
    assert (await client.get(URL, headers=dev)).json()[0]["title"] is None


async def test_requires_finding_read(client, make_user):
    _, h = await make_user("nobody@example.com")
    assert (await client.get(URL, headers=h)).status_code == 403
    assert (await client.post(URL, json={"config": NUMBER}, headers=h)).status_code == 403
    assert (await client.post(f"{URL}/defaults", headers=h)).status_code == 403


@pytest.mark.parametrize("config", [
    {"chart_type": "number", "metric": "count", "group_by": "severity"},
    {"chart_type": "bar", "metric": "count"},
    {"chart_type": "line", "metric": "count", "group_by": "severity"},
    {"chart_type": "pie", "metric": "opened", "group_by": "week"},
    {"chart_type": "pie", "metric": "sla_ratio", "group_by": "team"},
    {"chart_type": "radar", "metric": "count"},
    {"metric": "count"},
    {"chart_type": "number", "metric": "password"},
    {"chart_type": "table", "metric": "count", "group_by": "title"},
    {"chart_type": "number", "metric": "count", "sql": "1"},
    {"chart_type": "number", "metric": "count", "filters": {"status": ["gone"]}},
    {"chart_type": "bar", "metric": "count", "group_by": "ai_agent"},
])
async def test_bad_config(client, developer, config):
    _, h = developer
    assert (await client.post(URL, json={"config": config}, headers=h)).status_code == 422
    widget = await _create(client, h)
    r = await client.patch(f"{URL}/{widget['id']}", json={"config": config}, headers=h)
    assert r.status_code == 422


async def test_null_fields_rejected(client, developer):
    _, h = developer
    widget = await _create(client, h)
    for body in ({"config": None}, {"width": None}):
        r = await client.patch(f"{URL}/{widget['id']}", json=body, headers=h)
        assert r.status_code == 422, body


async def test_invisible_project_is_not_found(client, make_user, grant, builtin_policies, db):
    mine = await make_entity(db, "mine")
    other = await make_entity(db, "other")
    await db.commit()
    user, h = await make_user("scoped@example.com")
    await grant(user, "Разработчик", mine)

    config = lambda e: {**NUMBER, "filters": {"entity_id": str(e)}}  # noqa: E731
    widget = await _create(client, h, config(mine.id))
    for entity_id in (other.id, uuid.uuid4()):
        r = await client.post(URL, json={"config": config(entity_id)}, headers=h)
        assert r.status_code == 404
        r = await client.patch(f"{URL}/{widget['id']}", json={"config": config(entity_id)}, headers=h)
        assert r.status_code == 404
        r = await client.post(METRICS, json={"metric": "count", "filters": {"entity_id": str(entity_id)}}, headers=h)
        assert r.status_code == 404


async def test_order(client, developer):
    _, h = developer
    ids = [(await _create(client, h, title=str(i)))["id"] for i in range(3)]
    new = [ids[2], ids[0], ids[1]]
    r = await client.put(f"{URL}/order", json={"ids": new}, headers=h)
    assert r.status_code == 200, r.text
    assert [w["id"] for w in (await client.get(URL, headers=h)).json()] == new
    for bad in (ids[:2], [*ids, str(uuid.uuid4())], [ids[0], ids[0], ids[1]], []):
        assert (await client.put(f"{URL}/order", json={"ids": bad}, headers=h)).status_code == 422
    # новый — в конец
    last = await _create(client, h, title="last")
    assert (await client.get(URL, headers=h)).json()[-1]["id"] == last["id"]


async def test_limit(client, developer):
    _, h = developer
    for _ in range(MAX_WIDGETS):
        await _create(client, h)
    r = await client.post(URL, json={"config": NUMBER}, headers=h)
    assert r.status_code == 409


async def test_defaults(client, developer, db):
    _, h = developer
    r = await client.post(f"{URL}/defaults", headers=h)
    assert r.status_code == 201, r.text
    widgets = r.json()
    assert len(widgets) == len(DEFAULT_WIDGETS)
    assert [w["position"] for w in widgets] == list(range(len(DEFAULT_WIDGETS)))
    assert (await client.post(f"{URL}/defaults", headers=h)).status_code == 409
    # каждый конфиг стандартного набора принимается агрегатом
    for w in widgets:
        query = {k: v for k, v in w["config"].items() if k != "chart_type"}
        r = await client.post(METRICS, json=query, headers=h)
        assert r.status_code == 200, r.text
    actions = (await db.scalars(select(AuditLog.action))).all()
    assert actions == ["dashboard_widget.defaults"]


async def test_new_groups_total_and_status_filter(client, developer, db):
    _, h = developer
    entity = await make_entity(db, "svc")
    await make_finding(db, entity, "a", rule_id="r1", cwe="CWE-79", severity=Severity.high)
    await make_finding(db, entity, "b", rule_id="r1", cwe="CWE-89", status=FindingStatus.confirmed)
    await make_finding(db, entity, "c", rule_id="r2", status=FindingStatus.fixed)
    await db.commit()

    async def rows(**body):
        r = await client.post(METRICS, json=body, headers=h)
        assert r.status_code == 200, r.text
        return {x["key"]: x["value"] for x in r.json()["rows"]}

    assert await rows(metric="total") == {"all": 3}
    assert await rows(metric="total", group_by="status") == {"new": 1, "confirmed": 1, "fixed": 1}
    assert await rows(metric="total", group_by="rule_id") == {"r1": 2, "r2": 1}
    assert await rows(metric="total", group_by="cwe") == {"CWE-79": 1, "CWE-89": 1, None: 1}
    # фильтр статуса сужает, а не расширяет: закрытая в count не попадает
    both = {"status": ["confirmed", "fixed"]}
    assert await rows(metric="count", filters=both) == {"all": 1}
    assert await rows(metric="total", filters=both) == {"all": 2}
