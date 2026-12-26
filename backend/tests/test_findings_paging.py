"""Страницы списка уязвимостей: общее число в заголовке, без повторов и пропусков."""

from __future__ import annotations

from datetime import datetime, timezone

from tests.factories import make_entity, make_finding


async def test_total_header_and_stable_pages(client, db, admin):
    e = await make_entity(db)
    now = datetime.now(timezone.utc)
    for i in range(5):  # одинаковое время — порядок держится на номере
        await make_finding(db, e, f"f{i}", last_seen=now, first_seen=now)
    other = await make_entity(db, "other")
    await make_finding(db, other, "x")

    for order in ("last_seen", "severity"):
        ids: list[str] = []
        for offset in (0, 2, 4):
            r = await client.get(
                "/api/v1/findings", headers=admin[1],
                params={"entity_id": str(e.id), "order": order, "limit": 2, "offset": offset},
            )
            assert r.status_code == 200, r.text
            assert r.headers["X-Total-Count"] == "5"
            ids += [f["id"] for f in r.json()]
        assert len(ids) == len(set(ids)) == 5
