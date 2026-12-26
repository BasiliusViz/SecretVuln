import enum
import uuid

from sqlalchemy import Enum, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPKMixin


class WidgetWidth(str, enum.Enum):
    half = "half"
    full = "full"


class DashboardWidget(Base, UUIDPKMixin, TimestampMixin):
    """Виджет личного дашборда: JSON запроса к /metrics/aggregate + вид графика."""

    __tablename__ = "dashboard_widgets"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # None — название строит интерфейс из конфига
    title: Mapped[str | None] = mapped_column(String(200))
    config: Mapped[dict] = mapped_column(JSONB, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    width: Mapped[WidgetWidth] = mapped_column(
        Enum(WidgetWidth, name="widget_width"), default=WidgetWidth.half, nullable=False
    )
