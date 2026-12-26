"""ARQ worker — processes SARIF imports in the background."""

from __future__ import annotations

import asyncio
import logging
import traceback
import uuid
from datetime import datetime, timezone

from arq import Retry, create_pool, cron
from arq.connections import ArqRedis, RedisSettings
from arq.worker import func
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import get_settings
from app.models.import_ import Import, ImportStatus
from app.models.intel import IntelSource, IntelStatus
from app.services import builtin_triage, embeddings, storage
from app.services.import_processing import ImportRejected, apply_import
from app.services.intel.loader import get_state, load_source
from app.services.llm import LlmError
from app.services.risk_expiry import expire_risk_acceptances
from app.services.storage import load_sarif
from app.services.sarif import parse_sarif

logger = logging.getLogger("arq.worker")

# Разбор ИИ делит слоты воркера с импортами: одновременно идёт не больше одного,
# остальные откладываются (Retry) и слот не держат — импорты не ждут за моделью.
# Семафор — на процесс: при нескольких процессах arq разборов будет по одному на каждый.
# Очередь дольше ~4 часов (AI_MAX_TRIES × AI_RETRY_DEFER) хвост снимет с «max retries».
AI_CONCURRENCY = 1
AI_RETRY_DEFER = 15
AI_MAX_TRIES = 1000  # ~4 часа ожидания очереди по 15 с
_ai_slots = asyncio.Semaphore(AI_CONCURRENCY)
INTEL_JOB_TIMEOUT = 3600


def ai_job_id(finding_id) -> str:
    """Один разбор находки в очереди: дубль, пока прошлый не закончен, ARQ отбросит."""
    return f"ai:{finding_id}"


async def _mark_failed(session_factory: async_sessionmaker, import_id: str, error: str) -> None:
    async with session_factory() as db:
        imp = await db.get(Import, import_id)
        if imp:
            imp.status = ImportStatus.failed
            imp.error = error[-2000:]
            imp.finished_at = datetime.now(timezone.utc)
            await db.commit()


async def process_import(ctx: dict, import_id: str) -> None:
    session_factory: async_sessionmaker = ctx["session_factory"]

    async with session_factory() as db:
        imp = await db.get(Import, import_id)
        if imp is None:
            logger.error("Import %s not found", import_id)
            return

        imp.status = ImportStatus.processing
        await db.commit()

        try:
            runs = parse_sarif(load_sarif(imp.storage_key))
            stats = await apply_import(db, imp, runs)
            imp.status = ImportStatus.done
            imp.stats = stats
            imp.finished_at = datetime.now(timezone.utc)
            await db.commit()
            logger.info("Import %s done: %s", import_id, stats)
        except ImportRejected as exc:
            await db.rollback()
            await _mark_failed(session_factory, import_id, str(exc))
            logger.warning("Import %s rejected: %s", import_id, exc)
            return
        except Exception:
            await db.rollback()
            await _mark_failed(session_factory, import_id, traceback.format_exc())
            logger.exception("Import %s failed", import_id)
            return

        await enqueue_auto_triage(ctx, db, imp.id)
    await enqueue_embeddings(ctx)


async def enqueue_auto_triage(ctx: dict, db: AsyncSession, import_id: uuid.UUID) -> None:
    """Новые находки импорта — в очередь встроенного ИИ. Сбой тут импорт не роняет."""
    try:
        ids = await builtin_triage.pick_auto_triage(db, import_id)
        for finding_id in ids:
            await ctx["redis"].enqueue_job(
                "ai_triage_finding", str(finding_id), _job_id=ai_job_id(finding_id)
            )
        if ids:
            logger.info("Import %s: %d findings queued for AI triage", import_id, len(ids))
    except Exception:
        logger.exception("Import %s: AI triage enqueue failed", import_id)


async def ai_triage_finding(ctx: dict, finding_id: str) -> None:
    if not get_settings().ai_enabled:
        logger.info("AI triage of %s skipped: built-in AI is off", finding_id)
        return
    if _ai_slots.locked():
        raise Retry(defer=AI_RETRY_DEFER)
    session_factory: async_sessionmaker = ctx["session_factory"]
    async with _ai_slots, session_factory() as db:
        try:
            rows = await builtin_triage.triage_with_settings(db, uuid.UUID(finding_id))
            await db.commit()
        except LlmError as exc:
            await db.rollback()
            logger.warning("AI triage of %s failed: %s", finding_id, exc)
            return
    logger.info("AI triage of %s done: %d rows", finding_id, len(rows))


# Векторы считает одна задача с фиксированным id: две одновременно не идут (keep_result=0 —
# после окончания можно ставить снова). Ставится после импорта и cron раз в час: дочищает
# сбои модели и переиндексирует при смене модели.
EMBED_JOB_ID = "embed"
EMBED_LIMIT = 500  # находок за круг
EMBED_MAX_ROUNDS = 40  # потолок за один запуск, остальное — следующий


async def enqueue_embeddings(ctx: dict) -> None:
    if not get_settings().embeddings_enabled:
        return
    try:
        await ctx["redis"].enqueue_job("embed_pending", _job_id=EMBED_JOB_ID)
    except Exception:
        logger.exception("Embedding job enqueue failed")


async def embed_cron(ctx: dict) -> None:
    await enqueue_embeddings(ctx)


async def embed_pending(ctx: dict) -> None:
    session_factory: async_sessionmaker = ctx["session_factory"]
    total = 0
    async with session_factory() as db:
        try:
            for _ in range(EMBED_MAX_ROUNDS):
                done = await embeddings.embed_pending(db, limit=EMBED_LIMIT)
                total += done
                if done == 0:
                    break
        except LlmError as exc:
            await db.rollback()
            logger.warning("Embeddings stopped after %d findings: %s", total, exc)
            return
    logger.info("Embeddings: %d findings embedded", total)


async def expire_risks(ctx: dict) -> None:
    session_factory: async_sessionmaker = ctx["session_factory"]
    async with session_factory() as db:
        reopened = await expire_risk_acceptances(db)
    logger.info("Risk expiry: %d findings reopened", reopened)


async def load_intel(ctx: dict, source: str, storage_key: str, user_id: str | None) -> None:
    """Загрузка файла справочника: замена таблицы, пересчёт находок, аудит. Файл потом удаляется."""
    session_factory: async_sessionmaker = ctx["session_factory"]
    src = IntelSource(source)
    try:
        with storage.local_copy(storage_key) as path:
            async with session_factory() as db:
                state = await load_source(
                    db, src, path, user_id=uuid.UUID(user_id) if user_id else None
                )
        logger.info("Intel %s: %s", source, state.status.value)
    except Exception:  # хранилище или БД подвели — источник не должен висеть в loading
        logger.exception("Intel %s: load job failed", source)
        async with session_factory() as db:
            state = await get_state(db, src)
            state.status = IntelStatus.failed
            state.error = "Загрузка прервалась: не удалось прочитать файл или записать данные. Подробности — в журнале воркера"
            await db.commit()
    finally:
        try:
            storage.delete(storage_key)
        except Exception:
            logger.warning("Intel %s: could not delete %s", source, storage_key)


async def startup(ctx: dict) -> None:
    settings = get_settings()
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    ctx["session_factory"] = async_sessionmaker(engine, expire_on_commit=False)


async def shutdown(ctx: dict) -> None:
    factory: async_sessionmaker = ctx.get("session_factory")
    if factory:
        await factory.kw["bind"].dispose()


class WorkerSettings:
    functions = [
        process_import,
        # keep_result=0: после разбора повтор той же находки снова можно поставить в очередь;
        # таймаут — на два вызова модели (ответ + повтор с подсказкой об ошибке)
        func(
            ai_triage_finding,
            keep_result=0,
            max_tries=AI_MAX_TRIES,
            timeout=3 * get_settings().ai_timeout + 60,  # вектор + разбор с повтором
        ),
        func(embed_pending, keep_result=0, max_tries=1, timeout=1800),
        # большой файл БДУ/EPSS + пересчёт всех находок; повтор не нужен — статус failed
        func(load_intel, keep_result=0, max_tries=1, timeout=INTEL_JOB_TIMEOUT),
    ]
    cron_jobs = [
        cron(expire_risks, hour={3}, minute={0}),
        cron(embed_cron, minute={17}),
    ]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
    max_jobs = 4
    job_timeout = 300
    health_check_interval = 30  # для `arq --check` (healthcheck в docker-compose.prod.yml)


_pool: ArqRedis | None = None


async def enqueue_import(import_id: str) -> None:
    global _pool
    if _pool is None:
        settings = get_settings()
        _pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    await _pool.enqueue_job("process_import", import_id)


async def enqueue_ai_triage(finding_id: str) -> bool:
    """Ручной запуск разбора. Пока разбор находки в очереди или идёт, повтор отбрасывается;
    после окончания (`keep_result=0`) — снова можно. False — дубль, уже в очереди."""
    global _pool
    if _pool is None:
        settings = get_settings()
        _pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    job = await _pool.enqueue_job("ai_triage_finding", finding_id, _job_id=ai_job_id(finding_id))
    return job is not None


async def enqueue_intel(source: str, storage_key: str, user_id: str | None) -> None:
    global _pool
    if _pool is None:
        settings = get_settings()
        _pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    await _pool.enqueue_job("load_intel", source, storage_key, user_id)
