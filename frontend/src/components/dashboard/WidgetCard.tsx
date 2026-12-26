// Карточка виджета: название, подпись с периодом и фильтрами, меню действий.
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type { DashboardWidget } from "../../api/types";
import { WidgetBody } from "./WidgetBody";
import { usesPeriod, widgetTitle } from "./widgetConfig";

export type WidgetAction = "edit" | "width" | "up" | "down" | "delete";

export function WidgetCard({
  widget,
  entityId,
  entityPaths,
  first,
  last,
  busy,
  onAction,
}: {
  widget: DashboardWidget;
  entityId: string;
  entityPaths: Map<string, string>;
  first: boolean;
  last: boolean;
  busy: boolean;
  onAction: (action: WidgetAction) => void;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const menu = useRef<HTMLDivElement>(null);
  const { config } = widget;
  const title = widget.title ?? widgetTitle(t, config);
  const f = config.filters ?? {};

  useEffect(() => {
    if (!open) return;
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !menu.current?.contains(e.target as Node))
        setOpen(false);
    };
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", close);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", close);
    };
  }, [open]);

  const notes = [
    usesPeriod(config.metric, config.group_by ?? "none") &&
      t(`dashboard.periods.${config.period ?? "30d"}`),
    f.entity_id && (entityPaths.get(f.entity_id) ?? t("widgets.noAccess")),
    ...(f.severity ?? []).map((s) => t(`severity.${s}`)),
    ...(f.status ?? []).map((s) => t(`status.${s}`)),
    f.scanner,
    f.tag,
    f.kev != null && t(f.kev ? "widgets.kevYes" : "widgets.kevNo"),
  ].filter(Boolean);

  const item = (action: WidgetAction, key: string, disabled = false) => (
    <button
      role="menuitem"
      disabled={disabled || busy}
      onClick={() => {
        setOpen(false);
        onAction(action);
      }}
    >
      {t(key)}
    </button>
  );

  return (
    <section
      className={`dash-card widget ${widget.width === "full" ? "widget-full" : ""}`}
      aria-label={title}
    >
      <div className="widget-head">
        <div style={{ minWidth: 0 }}>
          <div className={config.chart_type === "number" ? "stat-label" : "dash-card-title"}>{title}</div>
          {notes.length > 0 && <div className="stat-hint">{notes.join(" · ")}</div>}
        </div>
        <div className="widget-menu" ref={menu}>
          <button
            className="widget-menu-toggle"
            aria-label={t("widgets.menu", { name: title })}
            aria-haspopup="menu"
            aria-expanded={open}
            onClick={() => setOpen((v) => !v)}
          >
            ⋯
          </button>
          {open && (
            <div role="menu" className="widget-menu-list">
              {item("edit", "widgets.edit")}
              {item("width", widget.width === "full" ? "widgets.narrower" : "widgets.wider")}
              {item("up", "widgets.up", first)}
              {item("down", "widgets.down", last)}
              {item("delete", "widgets.delete")}
            </div>
          )}
        </div>
      </div>
      <WidgetBody config={config} entityId={entityId} />
    </section>
  );
}
