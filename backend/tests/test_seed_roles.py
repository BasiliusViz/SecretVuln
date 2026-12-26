"""seed-roles: первый запуск и режим --missing-only (перезапуск Docker-стенда)."""

from __future__ import annotations

from sqlalchemy import select

from app import cli
from app.authz.enforcer import role_permissions, set_role_permissions
from app.models import Role


async def test_missing_only_keeps_edited_permissions(db):
    await cli.seed_roles(missing_only=True)
    names = set(await db.scalars(select(Role.name)))
    assert names == set(cli.BUILTIN_ROLES)
    name, (_desc, perms) = next(iter(cli.BUILTIN_ROLES.items()))
    assert set(role_permissions(name)) == set(perms)

    # админ урезал права — перезапуск их не возвращает, явный сброс возвращает
    set_role_permissions(name, [("finding", "read")])
    await cli.seed_roles(missing_only=True)
    assert role_permissions(name) == [("finding", "read")]
    await cli.seed_roles()
    assert set(role_permissions(name)) == set(perms)
