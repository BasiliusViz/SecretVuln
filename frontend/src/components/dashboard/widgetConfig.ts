// Что с чем сочетается в виджете — зеркало правил бэкенда (app/schemas/dashboard.py).
import type { TFunction } from "i18next";

import { apiJson } from "../../api/json";
import type {
  ChartType,
  MetricGroupBy,
  MetricName,
  MetricPeriod,
  MetricQuery,
  MetricResult,
  WidgetConfig,
} from "../../api/types";

export const METRICS: MetricName[] = [
  "count", "total", "opened", "resolved", "overdue", "sla_ratio", "mttr_days", "ai_agreement",
];
export const PERIOD_OPTIONS: MetricPeriod[] = ["7d", "30d", "90d", "365d"];
const GROUPS: MetricGroupBy[] = [
  "none", "severity", "status", "scanner", "rule_id", "cwe", "cwe_category",
  "team", "entity", "week", "ai_agent", "ai_model",
];
export const ADDITIVE: MetricName[] = ["count", "total", "opened", "resolved", "overdue"];
const SNAPSHOT: MetricName[] = ["count", "total", "overdue", "sla_ratio"];

export const groupsFor = (metric: MetricName): MetricGroupBy[] =>
  GROUPS.filter((g) => metric === "ai_agreement" || (g !== "ai_agent" && g !== "ai_model"));

export function chartsFor(metric: MetricName, group: MetricGroupBy): ChartType[] {
  if (group === "none") return ["number"];
  if (group === "week") return ["line", "bar", "table"];
  return ADDITIVE.includes(metric) ? ["bar", "hbar", "pie", "table"] : ["bar", "hbar", "table"];
}

/** У срезов «сейчас» период имеет смысл только при разбивке по неделям. */
export const usesPeriod = (metric: MetricName, group: MetricGroupBy) =>
  group === "week" || !SNAPSHOT.includes(metric);

export function widgetTitle(t: TFunction, config: WidgetConfig): string {
  const metric = t(`widgets.metrics.${config.metric}`);
  const group = config.group_by ?? "none";
  return group === "none"
    ? metric
    : t("widgets.autoTitle", { metric, group: t(`widgets.groups.${group}`) });
}

export function formatMetric(metric: MetricName, value: number | null): string {
  if (value === null) return "—";
  if (metric === "sla_ratio") return `${Math.round(value * 100)}%`;
  if (metric === "ai_agreement") return `${Math.round(value)}%`;
  if (metric === "mttr_days") return value.toFixed(1);
  return String(value);
}

/** Запрос агрегата по конфигу виджета; проект из шапки — только если свой не задан. */
export function metricQuery(config: WidgetConfig, headerEntityId: string): MetricQuery {
  const { chart_type: _, ...query } = config;
  void _;
  if (!headerEntityId || query.filters?.entity_id) return query;
  return { ...query, filters: { ...query.filters, entity_id: headerEntityId } };
}

export const fetchMetric = (query: MetricQuery) =>
  apiJson<MetricResult>("/api/v1/metrics/aggregate", "POST", query);

const DAY_MS = 24 * 60 * 60 * 1000;

/** Понедельники (YYYY-MM-DD, UTC) за период — чтобы недели без событий не выпадали из графика. */
export function weeksOf(period: MetricPeriod): string[] {
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const monday = today - ((new Date(today).getUTCDay() + 6) % 7) * DAY_MS;
  const start = today - parseInt(period, 10) * DAY_MS;
  const weeks: string[] = [];
  for (let d = monday; d + 7 * DAY_MS > start; d -= 7 * DAY_MS)
    weeks.unshift(new Date(d).toISOString().slice(0, 10));
  return weeks;
}
