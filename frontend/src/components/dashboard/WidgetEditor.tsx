// Конструктор виджета: метрика → группировка → вид → период → фильтры, с живым предпросмотром.
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { apiJson } from "../../api/json";
import type {
  ChartType,
  DashboardWidget,
  EntityNode,
  MetricGroupBy,
  MetricName,
  MetricPeriod,
  WidgetConfig,
  WidgetWidth,
} from "../../api/types";
import { SEVERITY_ORDER, type Severity } from "../../theme/severity";
import { Modal } from "../Modal";
import { PRIMARY_BUTTON } from "../ui";
import { WidgetBody } from "./WidgetBody";
import { chartsFor, groupsFor, METRICS, PERIOD_OPTIONS, usesPeriod, widgetTitle } from "./widgetConfig";

const STATUSES = [
  "new", "triaged", "confirmed", "in_progress", "false_positive", "risk_accepted", "fixed",
];
const DEFAULT_CONFIG: WidgetConfig = {
  chart_type: "hbar",
  metric: "count",
  group_by: "severity",
  period: "30d",
};

export function WidgetEditor({
  widget,
  entities,
  entityId,
  onClose,
  onSaved,
}: {
  widget: DashboardWidget | null;
  entities: EntityNode[];
  entityId: string;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useTranslation();
  const [title, setTitle] = useState(widget?.title ?? "");
  const [width, setWidth] = useState<WidgetWidth>(widget?.width ?? "half");
  const [config, setConfig] = useState<WidgetConfig>(widget?.config ?? DEFAULT_CONFIG);
  const [preview, setPreview] = useState(config);
  const [tags, setTags] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const filters = config.filters ?? {};
  const group = config.group_by ?? "none";

  useEffect(() => {
    void apiJson<string[]>("/api/v1/tags").then((r) => setTags(Array.isArray(r.data) ? r.data : []));
  }, []);
  // сканер и тег набираются руками — не слать запрос на каждую букву
  useEffect(() => {
    const id = setTimeout(() => setPreview(config), 300);
    return () => clearTimeout(id);
  }, [config]);

  /** Смена метрики или группировки оставляет только совместимые группировку и вид. */
  const setShape = (metric: MetricName, wanted: MetricGroupBy, chart: ChartType) => {
    const group_by = groupsFor(metric).includes(wanted) ? wanted : "none";
    const charts = chartsFor(metric, group_by);
    setConfig((c) => ({
      ...c,
      metric,
      group_by,
      chart_type: charts.includes(chart) ? chart : charts[0],
    }));
  };
  // пустые значения убираем: фильтр «не задан» и «пустая строка» — разное
  const setFilter = (patch: NonNullable<WidgetConfig["filters"]>) =>
    setConfig((c) => {
      const next = Object.fromEntries(
        Object.entries({ ...c.filters, ...patch }).filter(
          ([, v]) => v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0),
        ),
      );
      return { ...c, filters: next };
    });
  const toggle = <T extends string>(list: T[] | undefined, value: T): T[] =>
    list?.includes(value) ? list.filter((v) => v !== value) : [...(list ?? []), value];

  const save = async () => {
    setSaving(true);
    setError(null);
    // настройки не менялись — не шлём: проект виджета мог стать недоступен, а название сменить можно
    const same = widget && JSON.stringify(widget.config) === JSON.stringify(config);
    const body = { title: title.trim() || null, width, ...(same ? {} : { config }) };
    const res = widget
      ? await apiJson(`/api/v1/dashboard/widgets/${widget.id}`, "PATCH", body)
      : await apiJson("/api/v1/dashboard/widgets", "POST", body);
    setSaving(false);
    if (res.ok) onSaved();
    else setError(res.error || t("widgets.saveError"));
  };

  return (
    <Modal title={t(widget ? "widgets.editTitle" : "widgets.createTitle")} onClose={onClose}>
      <div className="widget-form">
        <label>
          {t("widgets.name")}
          <input
            value={title}
            maxLength={200}
            placeholder={widgetTitle(t, config)}
            onChange={(e) => setTitle(e.target.value)}
          />
          <span className="stat-hint">{t("widgets.nameHint")}</span>
        </label>
        <div className="widget-form-row">
          <label>
            {t("widgets.metric")}
            <select
              value={config.metric}
              onChange={(e) => setShape(e.target.value as MetricName, group, config.chart_type)}
            >
              {METRICS.map((m) => (
                <option key={m} value={m}>{t(`widgets.metrics.${m}`)}</option>
              ))}
            </select>
          </label>
          <label>
            {t("widgets.groupBy")}
            <select
              value={group}
              onChange={(e) => setShape(config.metric, e.target.value as MetricGroupBy, config.chart_type)}
            >
              {groupsFor(config.metric).map((g) => (
                <option key={g} value={g}>{t(`widgets.groups.${g}`)}</option>
              ))}
            </select>
          </label>
        </div>
        <div className="widget-form-row">
          <label>
            {t("widgets.chart")}
            <select
              value={config.chart_type}
              onChange={(e) => setConfig({ ...config, chart_type: e.target.value as ChartType })}
            >
              {chartsFor(config.metric, group).map((c) => (
                <option key={c} value={c}>{t(`widgets.charts.${c}`)}</option>
              ))}
            </select>
          </label>
          <label>
            {t("widgets.period")}
            <select
              value={config.period ?? "30d"}
              disabled={!usesPeriod(config.metric, group)}
              onChange={(e) => setConfig({ ...config, period: e.target.value as MetricPeriod })}
            >
              {PERIOD_OPTIONS.map((p) => (
                <option key={p} value={p}>{t(`dashboard.periods.${p}`)}</option>
              ))}
            </select>
          </label>
          <label>
            {t("widgets.width")}
            <select value={width} onChange={(e) => setWidth(e.target.value as WidgetWidth)}>
              <option value="half">{t("widgets.widthName.half")}</option>
              <option value="full">{t("widgets.widthName.full")}</option>
            </select>
          </label>
        </div>
        {!usesPeriod(config.metric, group) && (
          <span className="stat-hint">{t("widgets.periodIgnored")}</span>
        )}

        <fieldset>
          <legend>{t("widgets.severity")}</legend>
          {SEVERITY_ORDER.map((s) => (
            <label key={s} className="check">
              <input
                type="checkbox"
                checked={filters.severity?.includes(s) ?? false}
                onChange={() => setFilter({ severity: toggle<Severity>(filters.severity, s) })}
              />
              {t(`severity.${s}`)}
            </label>
          ))}
        </fieldset>
        <fieldset>
          <legend>{t("widgets.status")}</legend>
          {STATUSES.map((s) => (
            <label key={s} className="check">
              <input
                type="checkbox"
                checked={filters.status?.includes(s) ?? false}
                onChange={() => setFilter({ status: toggle(filters.status, s) })}
              />
              {t(`status.${s}`)}
            </label>
          ))}
        </fieldset>
        <div className="widget-form-row">
          <label>
            {t("widgets.project")}
            <select
              value={filters.entity_id ?? ""}
              onChange={(e) => setFilter({ entity_id: e.target.value })}
            >
              <option value="">{t("widgets.projectHeader")}</option>
              {filters.entity_id && !entities.some((e) => e.id === filters.entity_id) && (
                <option value={filters.entity_id}>{t("widgets.noAccess")}</option>
              )}
              {entities.map((e) => (
                <option key={e.id} value={e.id}>{e.path}</option>
              ))}
            </select>
          </label>
          <label>
            {t("widgets.scanner")}
            <input
              value={filters.scanner ?? ""}
              maxLength={100}
              onChange={(e) => setFilter({ scanner: e.target.value })}
            />
          </label>
        </div>
        <div className="widget-form-row">
          <label>
            {t("widgets.tag")}
            <input
              value={filters.tag ?? ""}
              maxLength={64}
              list="widget-tags"
              onChange={(e) => setFilter({ tag: e.target.value })}
            />
            <datalist id="widget-tags">
              {tags.map((tag) => (
                <option key={tag} value={tag} />
              ))}
            </datalist>
          </label>
          <label>
            {t("widgets.kev")}
            <select
              value={filters.kev == null ? "" : String(filters.kev)}
              onChange={(e) =>
                setFilter({ kev: e.target.value ? e.target.value === "true" : undefined })
              }
            >
              <option value="">{t("widgets.kevAny")}</option>
              <option value="true">{t("widgets.kevYes")}</option>
              <option value="false">{t("widgets.kevNo")}</option>
            </select>
          </label>
        </div>

        <div className="widget-preview" role="group" aria-label={t("widgets.preview")}>
          <span className="stat-hint">{t("widgets.preview")}</span>
          <WidgetBody config={preview} entityId={entityId} />
        </div>
        {error && (
          <div role="alert" style={{ color: "var(--sev-critical-text)", fontSize: 12 }}>
            {error}
          </div>
        )}
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
          <button onClick={onClose}>{t("common.cancel")}</button>
          <button style={PRIMARY_BUTTON} onClick={save} disabled={saving}>
            {saving ? t("common.loading") : t("common.save")}
          </button>
        </div>
      </div>
    </Modal>
  );
}
