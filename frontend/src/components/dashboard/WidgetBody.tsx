// Данные и отрисовка одного виджета (используется и в предпросмотре конструктора).
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { MetricRow, WidgetConfig } from "../../api/types";
import { SEVERITY_ORDER, useSeverityColors, type Severity } from "../../theme/severity";
import {
  ADDITIVE,
  fetchMetric,
  formatMetric,
  metricQuery,
  weeksOf,
} from "./widgetConfig";

const STATUS_ORDER = [
  "new", "triaged", "confirmed", "in_progress", "false_positive", "risk_accepted", "fixed",
];
const PIE_SLICES = 5;
const MAX_GROUPS = 50; // столько групп отдаёт /metrics/aggregate
const TOOLTIP = {
  background: "var(--bg-card)",
  border: "1px solid var(--border)",
  borderRadius: "var(--radius)",
  fontSize: 12,
  color: "var(--text-primary)",
};
const TICK = { fontSize: 11, fill: "var(--text-muted)" };

type Item = { key: string; label: string; value: number | null; color: string };
type State = { rows: MetricRow[] } | { error: "access" | "failed" } | null;

const shortWeek = (w: string) => `${w.slice(8, 10)}.${w.slice(5, 7)}`;

export function WidgetBody({ config, entityId }: { config: WidgetConfig; entityId: string }) {
  const { t } = useTranslation();
  const severityColors = useSeverityColors();
  const [state, setState] = useState<State>(null);
  const request = JSON.stringify(metricQuery(config, entityId));

  useEffect(() => {
    let alive = true;
    setState(null);
    const query = JSON.parse(request);
    void fetchMetric(query).then((res) => {
      if (!alive) return;
      if (res.ok && res.data) setState({ rows: res.data.rows });
      else setState({ error: res.status === 404 && query.filters?.entity_id ? "access" : "failed" });
    });
    return () => {
      alive = false;
    };
  }, [request]);

  if (state === null) return <p className="dash-muted">{t("common.loading")}</p>;
  if ("error" in state) {
    return (
      <p className="dash-muted">{t(state.error === "access" ? "widgets.noAccess" : "common.error")}</p>
    );
  }

  const { metric, chart_type: chart } = config;
  const group = config.group_by ?? "none";
  const fmt = (v: number | null) => formatMetric(metric, v);

  if (chart === "number") {
    const value = state.rows[0]?.value ?? null;
    const alarm = metric === "overdue" && !!value;
    return (
      <>
        <div className="stat-value" style={{ color: alarm ? "var(--sev-critical)" : undefined }}>
          {fmt(value)}
        </div>
        {value === null && <div className="stat-insight">{t("dashboard.noData")}</div>}
      </>
    );
  }

  const label = (row: MetricRow): string => {
    if (group === "week") return shortWeek(row.key ?? "");
    if (row.key === null) return t(group === "team" ? "team.none" : "widgets.noValue");
    if (group === "severity") return t(`severity.${row.key}`);
    if (group === "status") return t(`status.${row.key}`);
    return row.label ?? row.key;
  };

  let rows = state.rows;
  if (group === "week") {
    // недели без событий: у количеств — ноль, у долей и средних — пропуск
    const byKey = new Map(rows.map((r) => [r.key, r]));
    const empty = ADDITIVE.includes(metric) ? 0 : null;
    const keys = new Set([...weeksOf(config.period ?? "30d"), ...rows.map((r) => r.key ?? "")]);
    rows = rows.length
      ? [...keys].sort().map((key) => byKey.get(key) ?? { key, label: key, value: empty })
      : [];
  } else if (group === "severity" || group === "status") {
    const order: string[] = group === "severity" ? SEVERITY_ORDER : STATUS_ORDER;
    rows = [...rows].sort((a, b) => order.indexOf(a.key ?? "") - order.indexOf(b.key ?? ""));
  }
  if (rows.length === 0) return <p className="dash-muted">{t("dashboard.noData")}</p>;

  const items: Item[] = rows.map((r) => ({
    key: r.key ?? "—",
    label: label(r),
    value: r.value,
    color:
      group === "severity"
        ? severityColors[r.key as Severity]
        : metric === "overdue"
          ? "var(--sev-critical)"
          : "var(--accent)",
  }));

  if (chart === "hbar") {
    const max = Math.max(...items.map((i) => i.value ?? 0)) || 1;
    return (
      <div className="hbars">
        {items.map((i) => (
          <div key={i.key} style={{ display: "contents" }}>
            <span className="hbar-label" title={i.label}>{i.label}</span>
            <div className="track">
              <div
                className="fill"
                style={{ width: `${((i.value ?? 0) / max) * 100}%`, background: i.color }}
              />
            </div>
            <span className="num">{fmt(i.value)}</span>
          </div>
        ))}
      </div>
    );
  }

  if (chart === "table") {
    return (
      <div style={{ overflow: "auto", maxHeight: 320 }}>
        <table className="dash-table plain">
          <thead>
            <tr>
              <th>{t(`widgets.groups.${group}`)}</th>
              <th style={{ textAlign: "right" }}>{t("widgets.value")}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((i) => (
              <tr key={i.key}>
                <td>{i.label}</td>
                <td style={{ textAlign: "right" }}>{fmt(i.value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (chart === "pie") {
    // цветов критичности хватает на все доли; иначе — оттенки акцента и «Прочее»
    let slices = items;
    if (group !== "severity" && items.length > PIE_SLICES + 1) {
      const rest = items.slice(PIE_SLICES).reduce((sum, i) => sum + (i.value ?? 0), 0);
      slices = [
        ...items.slice(0, PIE_SLICES),
        { key: "__other", label: t("widgets.other"), value: rest, color: "var(--text-muted)" },
      ];
    }
    const opacity = (n: number) =>
      group === "severity" || slices[n].key === "__other" ? 1 : 1 - n * 0.16;
    return (
      <div className="widget-pie">
        <div style={{ width: 180, height: 180 }}>
          <ResponsiveContainer>
            <PieChart>
              <Pie data={slices} dataKey="value" nameKey="label" innerRadius={45} outerRadius={80}
                stroke="var(--bg-card)" isAnimationActive={false}>
                {slices.map((s, n) => (
                  <Cell key={s.key} fill={s.color} fillOpacity={opacity(n)} />
                ))}
              </Pie>
              <Tooltip contentStyle={TOOLTIP} itemStyle={{ color: "var(--text-primary)" }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <ul>
          {slices.map((s, n) => (
            <li key={s.key}>
              <i style={{ background: s.color, opacity: opacity(n) }} />
              <span>{s.label}</span>
              <b>{fmt(s.value)}</b>
            </li>
          ))}
          {rows.length >= MAX_GROUPS && (
            <li className="stat-hint">{t("widgets.truncated", { count: MAX_GROUPS })}</li>
          )}
        </ul>
      </div>
    );
  }

  const axes = (
    <>
      <CartesianGrid vertical={false} stroke="var(--border)" />
      <XAxis dataKey="label" tick={TICK} axisLine={{ stroke: "var(--border)" }} tickLine={false} minTickGap={12} />
      <YAxis allowDecimals={!ADDITIVE.includes(metric)} tick={TICK} axisLine={false} tickLine={false}
        tickFormatter={(v: number) => fmt(metric === "mttr_days" ? Math.round(v * 10) / 10 : v)} />
      <Tooltip cursor={{ fill: "var(--accent-bg)", stroke: "var(--border)" }} contentStyle={TOOLTIP}
        formatter={(v) => [fmt(typeof v === "number" ? v : null), t(`widgets.metrics.${metric}`)]} />
    </>
  );
  const margin = { top: 4, right: 8, left: -12, bottom: 0 };
  return (
    <div style={{ width: "100%", height: 220 }}>
      <ResponsiveContainer>
        {chart === "line" ? (
          <AreaChart data={items} margin={margin}>
            {axes}
            <Area type="monotone" dataKey="value" stroke="var(--accent)" strokeWidth={2}
              fill="var(--accent)" fillOpacity={0.18} />
          </AreaChart>
        ) : (
          <BarChart data={items} margin={margin}>
            {axes}
            <Bar dataKey="value" radius={[3, 3, 0, 0]}>
              {items.map((i) => (
                <Cell key={i.key} fill={i.color} />
              ))}
            </Bar>
          </BarChart>
        )}
      </ResponsiveContainer>
    </div>
  );
}
