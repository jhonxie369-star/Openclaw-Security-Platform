export interface SecurityEvent {
  key: string
  category: string
  subCategory: string
  threatLevel: 'critical' | 'high' | 'medium' | 'low' | 'info'
  recommendation: string
  eventTime: string
  subCategoryDescription: string
  eventInfo: string
  // Platform 扩展字段
  podId?: string
  clusterName?: string
  namespace?: string
  podIp?: string
}

export interface Statistics {
  total: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface MachineInfo {
  pod_id: string
  agent_id?: string
  display_name?: string
  cluster_name: string
  namespace: string
  pod_ip?: string
  previous_pod_ip?: string
  ip_changed_at?: string
  node_name?: string
  hostname?: string
  status: 'active' | 'inactive'
  last_heartbeat?: string
  guard_policy_version?: string
  guard_policy_applied?: boolean
  guard_policy_target_matched?: boolean
  guard_policy_enabled?: boolean
  guard_block_on_violation?: boolean
  guard_block_severity?: string[]
  guard_heartbeat_interval?: number
  guard_rule_count?: number
  guard_rule_count_by_op?: Record<string, number>
  guard_plugin_version?: string
  guard_last_policy_at?: string
  guard_target_version?: string | null
  guard_upgrade_status?: 'pending' | 'downloading' | 'verifying' | 'installing' | 'ready' | 'success' | 'failed' | 'skipped' | null
  guard_upgrade_error?: string | null
  guard_upgrade_at?: string | null
  labels?: Record<string, string>
  event_count: number
  critical_count: number
}

export interface ClusterOverview {
  cluster_name: string
  namespace: string
  pod_count: number
  total_events: number
  critical_count: number
  high_count: number
  medium_count: number
  last_event_time: string
}

export interface ThreatQueryParams {
  pod_id?: string
  cluster_name?: string
  namespace?: string
  limit?: number
}
