import request from '@/utils/request'

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type BindingTarget = 'all' | 'machine' | 'group'
export type PolicyMode = 'monitor' | 'enforce'

export interface Policy {
  policy_id: string
  name: string
  description: string | null
  rule_ids: string[]
  rule_count: number
  default_mode: PolicyMode
  rule_overrides: Record<string, PolicyMode>
  block_severity: Severity[]
  heartbeat_interval: number
  enabled: boolean
  is_builtin: boolean
  created_at: string
  updated_at: string
  bindings_count: number
}

export interface PolicyBinding {
  id: number
  target_type: BindingTarget
  target_value: string | null
  created_at: string
  created_by?: string | null
}

export interface PolicyDetail extends Policy {
  bindings: PolicyBinding[]
}

export interface EffectivePolicyForPod {
  pod_id: string
  agent_id: string | null
  display_name: string | null
  policies: Array<{
    policy_id: string
    name: string
    description: string | null
    rule_ids: string[]
    default_mode: PolicyMode
    rule_overrides: Record<string, PolicyMode>
    block_severity: Severity[]
    heartbeat_interval: number
    enabled: boolean
    is_builtin: boolean
  }>
  merged_rule_count: number
  rule_count_by_op: { exec: number; write: number; edit: number }
  rule_mode_map: Record<string, PolicyMode>
  has_enforce: boolean
  block_severity: Severity[]
  heartbeat_interval: number
  used_legacy_fallback: boolean
}

export interface PolicyBindingWithPolicy {
  id: number
  policy_id: string
  policy_name: string
  policy_enabled: boolean
  is_builtin: boolean
  target_type: BindingTarget
  target_value: string | null
  created_at: string
  default_mode: PolicyMode
  rule_overrides: Record<string, PolicyMode>
  block_severity: Severity[]
  rule_ids: string[]
}

export const getAllPolicyBindings = () =>
  request.get<PolicyBindingWithPolicy[]>('/api/v1/platform/guard-policy-bindings')

export const getPolicies = () => request.get<Policy[]>('/api/v1/platform/guard-policies')

export const getPolicy = (policyId: string) =>
  request.get<PolicyDetail>(`/api/v1/platform/guard-policies/${encodeURIComponent(policyId)}`)

export interface CreatePolicyInput {
  policy_id: string
  name: string
  description?: string | null
  rule_ids?: string[]
  default_mode?: PolicyMode
  rule_overrides?: Record<string, PolicyMode>
  block_severity?: Severity[]
  heartbeat_interval?: number
  enabled?: boolean
}

export const createPolicy = (data: CreatePolicyInput) =>
  request.post<Policy>('/api/v1/platform/guard-policies', data)

export type UpdatePolicyInput = Partial<Omit<CreatePolicyInput, 'policy_id'>>

export const updatePolicy = (policyId: string, data: UpdatePolicyInput) =>
  request.put<Policy>(`/api/v1/platform/guard-policies/${encodeURIComponent(policyId)}`, data)

export const deletePolicy = (policyId: string) =>
  request.delete(`/api/v1/platform/guard-policies/${encodeURIComponent(policyId)}`)

export const replacePolicyBindings = (
  policyId: string,
  bindings: Array<{ target_type: BindingTarget; target_value?: string | null }>,
) =>
  request.put<{ policy_id: string; bindings: PolicyBinding[]; count: number }>(
    `/api/v1/platform/guard-policies/${encodeURIComponent(policyId)}/bindings`,
    bindings,
  )

export const getEffectivePoliciesForMachine = (podIdOrAgentId: string) =>
  request.get<EffectivePolicyForPod>(
    `/api/v1/platform/machines/${encodeURIComponent(podIdOrAgentId)}/effective-policies`,
  )

export const deleteMachine = (podId: string, force = false) =>
  request.delete(
    `/api/v1/platform/machines/${encodeURIComponent(podId)}${force ? '?force=1' : ''}`,
  )

// Phase B: labels + label selector
export interface PodLabelsResponse {
  labels: Record<string, string>
  system_labels: Record<string, string>
  user_labels: Record<string, string>
}

export const getMachineLabels = (podId: string) =>
  request.get<PodLabelsResponse>(`/api/v1/platform/machines/${encodeURIComponent(podId)}/labels`)

export const updateMachineLabels = (podId: string, labels: Record<string, string>) =>
  request.put<{ ok: boolean; labels: Record<string, string> }>(
    `/api/v1/platform/machines/${encodeURIComponent(podId)}/labels`,
    { labels },
  )

export const bulkUpdateMachineLabels = (
  podIds: string[],
  labels: Record<string, string>,
  mode: 'merge' | 'replace' = 'merge',
) =>
  request.post<{ ok: boolean; affected: number }>(
    '/api/v1/platform/machines/labels/bulk',
    { pod_ids: podIds, labels, mode },
  )

export interface SelectorPreviewResult {
  selector: string
  exprs: Array<{ op: string; key: string; values?: string[] }>
  matched: Array<{
    pod_id: string
    agent_id: string | null
    display_name: string | null
    cluster_name: string
    namespace: string
    labels: Record<string, string>
    last_heartbeat: string
  }>
  total: number
}

export const previewLabelSelector = (selector: string) =>
  request.post<SelectorPreviewResult>(
    '/api/v1/platform/label-selector/preview',
    { selector },
  )
