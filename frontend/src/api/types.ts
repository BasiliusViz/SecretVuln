import type { Severity } from "../theme/severity";

export const OPEN_STATUSES = ["new", "triaged", "confirmed", "in_progress"];

export const REASON_TAGS = [
  "data_not_user_controlled",
  "test_code",
  "sanitized",
  "dead_code",
  "other",
] as const;
export type ReasonTag = (typeof REASON_TAGS)[number];

export interface GroupBrief {
  id: string;
  name: string;
}

export interface Group extends GroupBrief {
  description: string | null;
  source: string;
  member_count: number;
  // только в GET /groups?entity_id=: есть ли у группы finding:read на проекте
  has_access?: boolean | null;
}

export interface Finding {
  id: string;
  number: number;
  entity_id: string;
  import_id: string | null;
  title: string;
  description: string | null;
  severity: Severity;
  status: string;
  scanner: string;
  rule_id: string | null;
  cwe: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  scan_scope: string | null;
  commit_sha: string | null;
  fingerprint: string;
  first_seen: string;
  last_seen: string;
  created_at: string;
  assignee_group_id: string | null;
  assignee_user_id: string | null;
  assigned_manually: boolean;
  help_requested_at: string | null;
  sla_start_at: string | null;
  due_at: string | null;
  resolved_at: string | null;
  assignee_group: GroupBrief | null;
  assignee_user: { id: string; email: string; full_name: string | null } | null;
  ai_verdict: AiVerdict | null;
  /** Правило команды, подсказанное находке (этап 9) */
  memory_id: string | null;
  memory: MemoryBrief | null;
  /** Сводные поля обогащения (этап 10) */
  cves: string[];
  epss_max: number | null;
  kev: boolean;
  has_bdu: boolean;
}

export const INTEL_SOURCES = ["epss", "kev", "bdu", "cwe"] as const;
export type IntelSourceName = (typeof INTEL_SOURCES)[number];

/** Состояние справочника — GET /intel */
export interface IntelSource {
  source: IntelSourceName;
  status: "idle" | "loading" | "ok" | "failed";
  loaded_at: string | null;
  loaded_by: string | null;
  file_date: string | null;
  record_count: number | null;
  error: string | null;
  stale: boolean;
  stale_after_days: number | null;
}

export interface IntelKev {
  date_added: string | null;
  due_date: string | null;
  name: string | null;
  ransomware: boolean;
}

export interface IntelCve {
  id: string;
  epss: number | null;
  percentile: number | null;
  kev: IntelKev | null;
  bdu: { id: string; name: string | null; severity: string | null }[];
}

/** Блок «Угрозы» в карточке находки */
export interface FindingIntel {
  cwe: { id: string; name: string | null; category: string | null } | null;
  cves: IntelCve[];
  stale: IntelSourceName[];
  sources: Partial<Record<IntelSourceName, string | null>>;
}

/** Событие окна для сайдбара: число предложенных правил могло измениться */
export const MEMORIES_CHANGED = "sv:memories-changed";

export type MemoryDecision = "false_positive" | "risk_accepted";
export const MEMORY_STATUSES = ["approved", "suggested", "disabled"] as const;
export type MemoryStatus = (typeof MEMORY_STATUSES)[number];

/** Краткое правило в ответе находки */
export interface MemoryBrief {
  id: string;
  decision: MemoryDecision;
  reason_tag: ReasonTag | null;
  reason: string | null;
}

/** Правило команды: GET /memories */
export interface Memory extends MemoryBrief {
  entity_id: string;
  entity_path: string;
  entity_name: string;
  scanner: string | null;
  rule_id: string | null;
  cwe: string | null;
  path_glob: string | null;
  status: MemoryStatus;
  source: "manual" | "suggested";
  approved_at: string | null;
  created_at: string;
  updated_at: string;
  /** открытые находки с этой подсказкой */
  open_findings: number;
  can_manage: boolean;
}

export const AI_VERDICTS = ["true_positive", "false_positive", "uncertain"] as const;
export type AiVerdict = (typeof AI_VERDICTS)[number];

export interface AiAnalysis {
  id: string;
  finding_id: string;
  kind: "summary" | "triage";
  verdict: AiVerdict | null;
  confidence: number | null;
  title_plain: string | null;
  explanation: string | null;
  remediation: string | null;
  agent: string | null;
  model: string | null;
  prompt_version: string | null;
  created_by: string | null;
  author: { id: string; email: string; full_name: string | null } | null;
  created_at: string;
  review_status: "pending" | "accepted" | "rejected";
  reviewed_by: string | null;
  reviewer: { id: string; email: string; full_name: string | null } | null;
  reviewed_at: string | null;
  review_comment: string | null;
  /** Находки, на которые опирался вывод (встроенный триажёр triage-v2) */
  similar_ids: string[];
  /** Те же находки с номерами — только видимые; заполнено в списке выводов находки */
  similar?: { id: string; number: number }[];
}

/** Строка блока «Похожие находки»: GET /findings/{id}/similar */
export interface SimilarFinding {
  id: string;
  number: string; // "SV-N"
  title: string;
  entity_path: string;
  status: string;
  severity: Severity;
  similarity: number; // 0..1
  /** Последний переход статуса, сделанный человеком */
  decision: { status: string; reason: string | null; reason_tag: string | null; at: string } | null;
}

export interface SimilarResponse {
  /** Вектор этой находки ещё не посчитан */
  pending: boolean;
  items: SimilarFinding[];
}

export interface ApiToken {
  id: string;
  name: string;
  prefix: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface ServiceAccount {
  id: string;
  email: string;
  full_name: string | null;
  is_active: boolean;
  created_at: string;
  tokens: ApiToken[];
}

export interface FindingDetail extends Finding {
  entity_name: string;
  entity_path: string;
  code_url: string | null;
  code_url_head: string | null;
  help_text: string | null;
  intel: FindingIntel | null;
}

export interface FindingEvent {
  id: string;
  event_type: string;
  actor_type: string;
  actor_id: string | null;
  actor_name: string | null;
  from_status: string | null;
  to_status: string | null;
  reason: string | null;
  reason_tag: string | null;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface Decision {
  id: string;
  finding_id: string;
  finding_number: number | null;
  finding_title: string | null;
  decision_type: "false_positive" | "risk_accepted";
  status: "pending" | "approved" | "rejected" | "expired";
  reason_tag: ReasonTag | null;
  reason: string | null;
  expires_at: string | null;
  requested_by_id: string | null;
  /** запрос создан «по правилу команды» */
  memory_id: string | null;
  decision_comment: string | null;
  created_at: string;
  entity_path: string | null;
  can_approve: boolean;
}

export interface EntityNode {
  id: string;
  name: string;
  slug: string;
  path: string;
  parent_id: string | null;
  description?: string | null;
  // предок, видимый только как часть пути: серый, без перехода
  stub?: boolean;
}

export interface Binding {
  id: string;
  group_id: string;
  group_name: string;
  role_id: string;
  role_name: string;
  entity_id: string | null;
  // null — на всё дерево
  entity_path: string | null;
  created_at: string;
  created_by: string | null;
}

export interface RoleGrant {
  id: string;
  name: string;
  grantable: boolean;
  missing: string[];
}

export interface EntityBindings {
  own: Binding[];
  inherited: Binding[];
  // только при access:manage на проекте
  roles: RoleGrant[] | null;
}

export type SettingField =
  | "default_branch"
  | "owner_group_id"
  | "repo_url"
  | "repo_type"
  | "repo_path_prefix";

export interface SettingValue {
  value: string | null;
  source: "manual" | "file" | "inherited" | "unset";
  inherited_from: string | null;
}

export interface OwnershipRuleRead {
  id: string;
  pattern: string;
  group_id: string;
  group_name: string;
  position: number;
  source: string;
}

export interface EntitySettings {
  entity_id: string;
  path: string;
  fields: Record<SettingField, SettingValue>;
  ownership_rules: OwnershipRuleRead[];
  rules_source: "manual" | "file";
  inherited_rules: { entity_path: string; pattern: string; group_id: string; group_name: string }[];
  pinned_fields: string[];
  has_config_file: boolean;
  config_commit_sha: string | null;
  config_applied_at: string | null;
  warnings: string[];
  sla: EffectiveSla;
  tags: string[];
  effective_tags: { tag: string; inherited_from: string | null }[];
}

export interface EffectiveSla {
  policy_id: string | null;
  policy_name: string | null;
  /** своя политика узла; иначе унаследована (inherited_from) или по умолчанию */
  own: boolean;
  inherited_from: string | null;
  is_default: boolean;
}

export const SLA_DAY_FIELDS = ["days_critical", "days_high", "days_medium", "days_low", "days_info"] as const;
export type SlaDayField = (typeof SLA_DAY_FIELDS)[number];

export interface SlaPolicy extends Record<SlaDayField, number | null> {
  id: string;
  name: string;
  is_default: boolean;
  /** сколько проектов назначили политику напрямую */
  entities_count: number;
  created_at: string;
  updated_at: string;
}

export interface NoisyRule {
  scanner: string;
  rule_id: string;
  decided: number;
  false_positive: number;
  fp_ratio: number;
  top_reasons: { reason_tag: string; count: number }[];
}

export type MetricName = "count" | "total" | "opened" | "resolved" | "overdue" | "sla_ratio" | "mttr_days" | "ai_agreement";
export type MetricGroupBy = "none" | "severity" | "scanner" | "team" | "entity" | "week" | "ai_agent" | "ai_model" | "cwe_category" | "status" | "rule_id" | "cwe";
export type MetricPeriod = "7d" | "30d" | "90d" | "365d";

/** JSON виджета дашборда — то же, что принимает POST /metrics/aggregate */
export interface MetricQuery {
  metric: MetricName;
  group_by?: MetricGroupBy;
  period?: MetricPeriod;
  filters?: { severity?: Severity[]; scanner?: string; status?: string[]; entity_id?: string; tag?: string; kev?: boolean };
}

export interface MetricRow {
  key: string | null;
  label: string | null;
  value: number | null;
  // только у ai_agreement: по скольким рассмотренным выводам посчитано
  count?: number | null;
}

export interface MetricResult {
  metric: MetricName;
  group_by: MetricGroupBy;
  period: MetricPeriod;
  rows: MetricRow[];
}

export type ChartType = "number" | "bar" | "hbar" | "line" | "pie" | "table";
export type WidgetWidth = "half" | "full";

export interface WidgetConfig extends MetricQuery {
  chart_type: ChartType;
}

export interface DashboardWidget {
  id: string;
  title: string | null;
  config: WidgetConfig;
  position: number;
  width: WidgetWidth;
}

export interface BulkResult {
  applied: number;
  skipped: { id: string; reason: string }[];
}

export interface UserBrief {
  id: string;
  email: string;
  display_name: string | null;
}

export interface ImportRecord {
  id: string;
  entity_id: string;
  filename: string;
  scanner: string | null;
  status: string;
  stats: { created?: number; updated?: number; duplicates?: number; total_results?: number };
  error: string | null;
  created_at: string;
  finished_at: string | null;
  uploaded_by: UserBrief | null;
}

/** Строка журнала аудита. `changes`: значение `[было, стало]` — правка поля, иначе — просто значение */
export interface AuditEntry {
  id: string;
  created_at: string;
  actor_type: "user" | "system";
  actor_id: string | null;
  actor_label: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  target_label: string | null;
  entity_id: string | null;
  entity_path: string | null;
  ip: string | null;
  changes: Record<string, unknown> | null;
}

export interface AuditPage {
  items: AuditEntry[];
  total: number;
}

/** Фильтры GET /audit; `action` — точные действия или префиксы с точкой (`binding.`), объединяются через ИЛИ */
export interface AuditQuery {
  entity_id?: string;
  subtree?: boolean;
  actor?: string;
  action?: string[];
  date_from?: string;
  date_to?: string;
  limit?: number;
  offset?: number;
}

/** Группы фильтра «Действие» → префиксы для повторяющегося `action` */
export const AUDIT_ACTION_GROUPS: Record<string, string[]> = {
  auth: ["auth."],
  projects: ["entity.", "ownership.", "findings."],
  access: ["binding."],
  groups: ["group."],
  roles: ["role."],
  sla: ["sla_policy."],
  imports: ["import."],
  memories: ["memory."],
  dashboard: ["dashboard_widget."],
  intel: ["intel."],
  agents: ["service_account.", "token.", "ai_triage."],
};
