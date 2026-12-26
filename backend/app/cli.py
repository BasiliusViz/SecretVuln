"""CLI-утилиты SecretVuln.

Запуск (из каталога backend, с активным venv):
    python -m app.cli create-admin --email admin@example.com --password ...

Значения можно передать и через окружение: SV_ADMIN_EMAIL / SV_ADMIN_PASSWORD /
SV_ADMIN_NAME. Без аргументов утилита спросит их интерактивно.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys

from sqlalchemy import func, select

from app.core.security import hash_password
from app.db.session import async_session_factory, engine
from app.models import User
from app.models.user import AuthSource

MIN_PASSWORD_LEN = 8


async def create_admin(email: str, password: str, full_name: str | None) -> None:
    async with async_session_factory() as db:
        total_users = await db.scalar(select(func.count()).select_from(User))
        user = await db.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(
                email=email,
                full_name=full_name,
                hashed_password=hash_password(password),
                auth_source=AuthSource.local,
                is_superuser=True,
                is_active=True,
            )
            db.add(user)
            action = "создан"
        else:
            user.hashed_password = hash_password(password)
            user.auth_source = AuthSource.local
            user.is_superuser = True
            user.is_active = True
            action = "обновлён (пароль сброшен, выданы права суперадмина)"
        await db.commit()

    await engine.dispose()
    print(f"✓ Суперадмин {action}: {email}")
    if total_users == 0:
        print("  Это первый пользователь в системе — теперь можно войти через веб-интерфейс.")


async def create_user(email: str, password: str, full_name: str | None) -> bool:
    """Локальный пользователь без прав (права — через группы). Существующего не трогает."""
    async with async_session_factory() as db:
        if await db.scalar(select(User).where(User.email == email)) is not None:
            await engine.dispose()
            return False
        db.add(
            User(
                email=email,
                full_name=full_name,
                hashed_password=hash_password(password),
                auth_source=AuthSource.local,
                is_superuser=False,
                is_active=True,
            )
        )
        await db.commit()
    await engine.dispose()
    return True


# Встроенные роли: имя → список (ресурс, действие).
_R = ["entity", "finding", "import", "group", "role", "sla"]
BUILTIN_ROLES: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "Наблюдатель": (
        "Только чтение во всех разделах",
        [(r, "read") for r in _R],
    ),
    "Разработчик": (
        "Видит находки, берёт в работу, запрашивает «ложное срабатывание» и принятие риска",
        [
            ("entity", "read"), ("finding", "read"), ("finding", "triage"), ("import", "read"),
            ("sla", "read"),
        ],
    ),
    "Аудитор": (
        "Чтение везде + разбор находок",
        [(r, "read") for r in _R] + [("finding", "triage"), ("audit", "read")],
    ),
    "Инженер ИБ": (
        "Полный доступ к активам, находкам и импортам, одобряет решения по находкам",
        [
            ("entity", "read"), ("entity", "write"), ("entity", "delete"),
            ("finding", "read"), ("finding", "write"), ("finding", "delete"),
            ("finding", "triage"), ("finding", "approve"),
            ("import", "read"), ("import", "import"), ("import", "delete"),
            ("group", "read"),
            ("sla", "read"), ("sla", "manage"), ("sla", "assign"),
            ("memory", "manage"),
        ],
    ),
    "Руководитель команды": (
        "Ведёт свою ветку проектов: разбор находок, импорты, SLA и раздача доступа команде",
        [
            ("entity", "read"), ("entity", "write"),
            ("finding", "read"), ("finding", "triage"),
            ("import", "read"), ("import", "import"),
            ("sla", "read"), ("sla", "assign"),
            ("access", "manage"),
            ("group", "read"),
            ("audit", "read"),
        ],
    ),
    "ИИ-агент": (
        "Сервисный аккаунт ИИ: читает уязвимости и пишет выводы, статус не меняет",
        [("entity", "read"), ("finding", "read"), ("finding", "analyze")],
    ),
    "Администратор": (
        "Все права, включая управление группами и ролями",
        [
            ("entity", "read"), ("entity", "write"), ("entity", "delete"),
            ("finding", "read"), ("finding", "write"), ("finding", "delete"),
            ("finding", "triage"), ("finding", "approve"), ("finding", "analyze"),
            ("import", "read"), ("import", "import"), ("import", "delete"),
            ("group", "read"), ("group", "write"), ("group", "delete"),
            ("role", "read"), ("role", "write"), ("role", "delete"),
            ("sla", "read"), ("sla", "manage"), ("sla", "assign"),
            ("access", "manage"),
            ("audit", "read"),
            ("token", "manage"),
            ("memory", "manage"),
            ("intel", "manage"),
        ],
    ),
}


async def seed_roles(*, missing_only: bool = False) -> None:
    """`missing_only` — не трогать существующие роли: их права могли поменять в админке."""
    from sqlalchemy import select

    from app.authz.enforcer import set_role_permissions
    from app.models import Role

    async with async_session_factory() as db:
        for name, (desc, perms) in BUILTIN_ROLES.items():
            role = await db.scalar(select(Role).where(Role.name == name))
            if role is not None and missing_only:
                continue
            if role is None:
                role = Role(name=name, description=desc, is_builtin=True)
                db.add(role)
                action = "создана"
            else:
                role.description = desc
                role.is_builtin = True
                action = "обновлена"
            # права раньше роли: при сбое между шагами роль без прав не останется «готовой»
            set_role_permissions(name, perms)
            await db.commit()
            print(f"✓ роль «{name}» {action} ({len(perms)} прав)")

        from app.services.intel.builtin import seed_builtin_cwe

        loaded = await seed_builtin_cwe(db)
        if loaded:
            print(f"✓ справочник CWE загружен ({loaded} записей)")

    await engine.dispose()


async def backfill_intel() -> None:
    from app.services.intel.builtin import backfill_cves

    async with async_session_factory() as db:
        changed, updated = await backfill_cves(db)
    await engine.dispose()
    print(f"✓ CVE заполнены у {changed} уязвимостей, сводные поля обновлены у {updated}")


def _cmd_backfill_intel(args: argparse.Namespace) -> int:
    asyncio.run(backfill_intel())
    return 0


def _cmd_seed_roles(args: argparse.Namespace) -> int:
    asyncio.run(seed_roles(missing_only=args.missing_only))
    return 0


def _read_credentials(args: argparse.Namespace) -> tuple[str, str] | None:
    email = (args.email or input("Email: ")).strip().lower()
    password = args.password or getpass.getpass("Пароль: ")
    if not email or not password:
        print("Нужны и email, и пароль.", file=sys.stderr)
        return None
    if len(password) < MIN_PASSWORD_LEN:
        print(f"Пароль должен быть не короче {MIN_PASSWORD_LEN} символов.", file=sys.stderr)
        return None
    return email, password


def _cmd_create_admin(args: argparse.Namespace) -> int:
    creds = _read_credentials(args)
    if creds is None:
        return 1
    asyncio.run(create_admin(*creds, args.name))
    return 0


def _cmd_create_user(args: argparse.Namespace) -> int:
    creds = _read_credentials(args)
    if creds is None:
        return 1
    if not asyncio.run(create_user(*creds, args.name)):
        print(f"Пользователь {creds[0]} уже есть — не меняю.", file=sys.stderr)
        return 1
    print(f"✓ Пользователь создан: {creds[0]}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-admin", help="Создать/обновить локального суперадмина")
    p.add_argument("--email", default=os.getenv("SV_ADMIN_EMAIL"))
    p.add_argument("--password", default=os.getenv("SV_ADMIN_PASSWORD"))
    p.add_argument("--name", default=os.getenv("SV_ADMIN_NAME", "Администратор"))
    p.set_defaults(func=_cmd_create_admin)

    pu = sub.add_parser(
        "create-user", help="Создать/обновить локального пользователя без прав (права — через группы)"
    )
    pu.add_argument("--email")
    pu.add_argument("--password")
    pu.add_argument("--name")
    pu.set_defaults(func=_cmd_create_user)

    ps = sub.add_parser("seed-roles", help="Создать встроенные роли с правами и справочник CWE")
    ps.add_argument(
        "--missing-only", action="store_true",
        help="Только создать недостающие роли; права существующих не сбрасывать",
    )
    ps.set_defaults(func=_cmd_seed_roles)

    pb = sub.add_parser(
        "backfill-intel",
        help="Извлечь CVE у уже загруженных уязвимостей и пересчитать EPSS/KEV/БДУ (один раз)",
    )
    pb.set_defaults(func=_cmd_backfill_intel)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
