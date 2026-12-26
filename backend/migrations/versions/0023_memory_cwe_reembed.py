"""triage_memories.cwe: only the CWE id; findings.cwe without leading zeros; re-embed findings whose CWE changed

Revision ID: 0023
Revises: 0022
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Нули убираем как текст: приведение к int упало бы на длинном номере из чужого отчёта
    # Правило с «CWE-89: Improper …» или «89» не совпадало с находкой, где теперь только «CWE-89»
    op.execute(
        r"""
        UPDATE triage_memories
           SET cwe = 'CWE-' || coalesce(nullif(ltrim(substring(cwe from '[Cc][Ww][Ee]-(\d+)'), '0'), ''), '0')
         WHERE cwe IS NOT NULL
           AND cwe !~ '^CWE-(0|[1-9]\d*)$'
           AND cwe ~ '[Cc][Ww][Ee]-\d+'
        """
    )
    op.execute(
        r"""
        UPDATE triage_memories
           SET cwe = 'CWE-' || coalesce(nullif(ltrim(trim(cwe), '0'), ''), '0')
         WHERE cwe ~ '^\s*\d{1,6}\s*$'
        """
    )
    # CodeQL «cwe-089» сохранялся с ведущим нулём и не находился в справочнике
    op.execute(
        r"""
        UPDATE findings
           SET cwe = 'CWE-' || coalesce(nullif(ltrim(substring(cwe from '^CWE-(\d+)$'), '0'), ''), '0')
         WHERE cwe ~ '^CWE-0\d*$'
        """
    )
    # 0022 и правка выше меняли findings.cwe без updated_at — векторы с прежним CWE в тексте пересчитаются
    op.execute(
        """
        UPDATE finding_embeddings
           SET source_updated_at = NULL
         WHERE finding_id IN (SELECT id FROM findings WHERE cwe IS NOT NULL)
        """
    )


def downgrade() -> None:
    # Исходный текст не сохранён — откатывать нечего
    pass
