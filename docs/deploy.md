# Запуск SecretVuln в Docker

Нужен Docker (Desktop) с Compose v2. Команды выполняются из корня проекта.
Ниже `dc` — сокращение для:

```
docker compose --env-file .env.prod -f docker-compose.prod.yml
```

## Запуск

```
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```

Скрипт при первом запуске создаёт `.env.prod` со случайными секретами, собирает образы,
применяет миграции, заводит встроенные роли и ждёт готовности. Интерфейс —
http://localhost:8080 (другой порт: `-Port 8090` или `SV_HTTP_PORT` в `.env.prod`).

Без PowerShell: скопируйте `.env.prod.example` в `.env.prod`, заполните `SV_DB_PASSWORD`
(только буквы и цифры) и `SV_JWT_SECRET` (не короче 32 символов), затем `dc up -d --build`.

Наружу открыт только веб-сервер; база и Redis доступны только внутри сети compose.
HTTPS здесь нет, поэтому интерфейс слушает только `127.0.0.1`. Для доступа по сети поставьте
перед ним прокси с TLS; если прокси на другой машине — `SV_HTTP_BIND=0.0.0.0` в `.env.prod`.
За прокси в журнале аудита вместо IP пользователя будет адрес прокси.

## Администратор

```
dc exec api python -m app.cli create-admin --email you@example.com
```

Пароль (не короче 8 символов) команда спросит сама. Та же команда меняет пароль.

## Обновление

Сделайте резервную копию, затем:

```
git pull
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```

Миграции применяются автоматически (сервис `migrate`). Права существующих ролей при этом не
меняются. Если новая версия добавила права, выдайте их в админке или верните встроенные роли
к исходному набору (ваши правки в них сбросятся): `dc exec api python -m app.cli seed-roles`.

## Резервная копия

Нужны три вещи: база, загруженные файлы и `.env.prod` (храните отдельно и в секрете).
Перед новой копией уберите старую папку `backups`, иначе файлы вложатся в `backups/sarif/sarif`.

```
mkdir backups
dc exec postgres pg_dump -U secretvuln -Fc -f /tmp/db.dump secretvuln
dc cp postgres:/tmp/db.dump backups/db.dump
dc cp api:/data/sarif backups/sarif
```

Восстановление (текущая база удаляется целиком; на новой машине сначала верните `.env.prod`
и выполните запуск). База создаётся заново: иначе копия старой версии смешается с новыми
таблицами. Недостающие миграции применит последняя команда.

```
dc --profile mcp stop api worker mcp
dc cp backups/db.dump postgres:/tmp/db.dump
dc exec postgres dropdb -U secretvuln --force secretvuln
dc exec postgres createdb -U secretvuln secretvuln
dc exec postgres pg_restore -U secretvuln -d secretvuln --exit-on-error /tmp/db.dump
dc run --rm --no-deps -u root -v ./backups/sarif:/restore api sh -c "cp -r /restore/. /data/sarif/ && chown -R app /data/sarif"
dc up -d
```

## ИИ

Раскомментируйте в `.env.prod` `SV_AI_BASE_URL`, `SV_AI_MODEL` (и `SV_AI_API_KEY`, если нужен),
для «Похожих находок» — `SV_AI_EMBED_MODEL`; затем `dc up -d`. Модель на этой же машине
доступна из контейнера по адресу `http://host.docker.internal:11434/v1` (пример для Ollama;
на Linux она должна слушать не только 127.0.0.1).

## MCP для агентов

`scripts\start.ps1 -Mcp` (или `dc --profile mcp up -d`). Адрес — `http://localhost:8080/mcp`,
авторизация — API-токен `sv_…` сервисного аккаунта. После обновления запускайте с тем же ключом.

## LDAP

В `.env.prod` задайте `SV_LDAP_ENABLED=true` и все параметры `SV_LDAP_*` из примера, затем
`dc up -d`. Соответствие групп настраивается в веб-интерфейсе.

## Остановка

```
dc --profile mcp down
```

Данные остаются в томах. `down -v` удаляет их безвозвратно.

## Если что-то не так

`dc ps -a` — состояние, `dc logs api worker migrate web` — логи.
