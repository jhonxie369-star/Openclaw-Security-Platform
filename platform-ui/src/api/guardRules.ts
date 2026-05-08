import request from '@/utils/request'

export type OpPoint = 'exec' | 'write' | 'edit'
export type RuleEngine = 'regex' | 'keyword' | 'ast' | 'llm' | 'hybrid' | 'custom'
export type RuleSeverity = 'critical' | 'high' | 'medium' | 'low'
export type RuleStatus = 'draft' | 'testing' | 'published' | 'deprecated'
export type RuleDecisionMode = 'deterministic' | 'probabilistic'
export type RuleExecutionMode = 'sync' | 'async'
export type RuleSource = 'builtin' | 'custom'
export type GuardTargetScope = 'all' | 'pods' | 'groups'

export interface GuardPolicy {
  policy_version: string
  block_on_violation: boolean
  block_severity: RuleSeverity[]
  heartbeat_interval: number
  enabled: boolean
  target_scope: GuardTargetScope
  target_pod_ids: string[]
  target_groups: string[]
  updated_at: string
}

export interface GuardRule {
  id: number
  rule_id: string
  name: string
  description: string | null
  category: string
  tags: string[]
  severity: RuleSeverity
  applies_to: OpPoint[]
  engine: RuleEngine
  engine_config: Record<string, any>
  decision_mode: RuleDecisionMode
  confidence_threshold: number | null
  execution_mode: RuleExecutionMode
  reason: string
  references: string[]
  false_positive: string | null
  test_positive: string[]
  test_negative: string[]
  source: RuleSource
  status: RuleStatus
  version: number
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface GuardRuleCategory {
  code: string
  name: string
  parent_code: string | null
  description: string | null
  sort_order: number
}

export type GuardRulePayload = Omit<GuardRule, 'id' | 'source' | 'version' | 'created_at' | 'updated_at'>
export type GuardRuleUpdatePayload = Partial<Omit<GuardRulePayload, 'rule_id'>>
export type GuardPolicyPayload = Partial<Pick<GuardPolicy, 'block_on_violation' | 'block_severity' | 'heartbeat_interval' | 'enabled' | 'target_scope' | 'target_pod_ids' | 'target_groups'>>

export interface GuardTargetPod {
  pod_id: string
  agent_id?: string
  display_name?: string
  cluster_name: string
  namespace: string
  pod_ip?: string
  previous_pod_ip?: string
  ip_changed_at?: string
  hostname?: string
  last_heartbeat?: string
}

export interface GuardTargetGroup {
  key: string
  cluster_name: string
  namespace: string
}

export interface GuardTargets {
  pods: GuardTargetPod[]
  groups: GuardTargetGroup[]
}

export interface RuleTestResult {
  matched: boolean
  matches: GuardRule[]
}

/** heartbeat / effective 接口返回的、客户端实际会加载的规则快照（瘦身版） */
export interface EffectiveGuardRule {
  id: string
  name?: string
  severity: RuleSeverity
  category: string
  applies_to: OpPoint[]
  engine: RuleEngine
  engine_config: Record<string, any>
  decision_mode?: RuleDecisionMode
  execution_mode?: RuleExecutionMode
  reason: string
}

export interface EffectiveGuardPolicy {
  pod_id: string
  agent_id?: string
  display_name?: string
  cluster_name: string
  namespace: string
  pod_ip?: string
  previous_pod_ip?: string
  ip_changed_at?: string
  hostname?: string
  policy_version: string
  rule_digest: string
  policy_enabled: boolean
  target_scope?: GuardTargetScope
  target_matched?: boolean
  applied: boolean
  has_enforce: boolean
  rule_mode_map: Record<string, 'monitor' | 'enforce'>
  block_severity: RuleSeverity[]
  heartbeat_interval: number
  rules: EffectiveGuardRule[]
  rule_count: number
  rule_count_by_op: Record<OpPoint, number>
}

export interface EnrollmentTokenPayload {
  description?: string
  max_uses?: number
  expires_in_hours?: number
}

export interface EnrollmentToken {
  token?: string
  token_hint?: string
  description?: string | null
  cluster_name?: string | null
  namespace?: string | null
  max_uses: number
  used_count?: number
  failed_auth_count?: number
  locked_until?: string | null
  expires_at?: string | null
  created_at?: string
  created_by?: string | null
  revoked_at?: string | null
  revoked_by?: string | null
}

export interface GuardRuleQuery {
  op?: OpPoint
  engine?: RuleEngine
  source?: RuleSource
  status?: RuleStatus
  enabled?: boolean
  category?: string
  keyword?: string
}

export const getGuardPolicy = () => request.get<GuardPolicy>('/api/v1/platform/guard-policy')
export const getEffectiveGuardPolicy = (identity: string) => request.get<EffectiveGuardPolicy>(`/api/v1/platform/guard-policy/effective?agent_id=${encodeURIComponent(identity)}`)
export const updateGuardPolicy = (data: GuardPolicyPayload) => request.put<GuardPolicy>('/api/v1/platform/guard-policy', data)
export const getGuardTargets = () => request.get<GuardTargets>('/api/v1/platform/guard-targets')
export const getEnrollmentTokens = () => request.get<EnrollmentToken[]>('/api/v1/platform/enrollment-tokens')
export const createEnrollmentToken = (data: EnrollmentTokenPayload) => request.post<EnrollmentToken>('/api/v1/platform/enrollment-tokens', data)
export const revokeEnrollmentToken = (tokenHint: string) =>
  request.post<{ ok: boolean; token_hint: string; revoked_at: string }>(
    `/api/v1/platform/enrollment-tokens/${encodeURIComponent(tokenHint)}/revoke`,
  )
export const getGuardRuleCategories = () => request.get<GuardRuleCategory[]>('/api/v1/platform/guard-rule-categories')
export const getGuardRules = (query?: GuardRuleQuery) => {
  const params = new URLSearchParams()
  if (query?.op) params.set('op', query.op)
  if (query?.engine) params.set('engine', query.engine)
  if (query?.source) params.set('source', query.source)
  if (query?.status) params.set('status', query.status)
  if (query?.enabled !== undefined) params.set('enabled', String(query.enabled))
  if (query?.category) params.set('category', query.category)
  if (query?.keyword) params.set('keyword', query.keyword)
  const qs = params.toString()
  return request.get<GuardRule[]>(`/api/v1/platform/guard-rules${qs ? `?${qs}` : ''}`)
}
export const createGuardRule = (data: GuardRulePayload) => request.post<{ rule: GuardRule; policy_version: string }>('/api/v1/platform/guard-rules', data)
export const updateGuardRule = (id: number, data: GuardRuleUpdatePayload) => request.put<{ rule: GuardRule; policy_version: string }>(`/api/v1/platform/guard-rules/${id}`, data)
export const deleteGuardRule = (id: number) => request.delete<{ deleted: GuardRule; policy_version: string }>(`/api/v1/platform/guard-rules/${id}`)
export const testGuardRule = (op: OpPoint, input: string) => request.post<RuleTestResult>('/api/v1/platform/guard-rules/test', { op, input })
