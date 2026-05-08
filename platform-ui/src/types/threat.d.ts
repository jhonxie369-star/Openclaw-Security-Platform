export interface ThreatEvent {
  id: string
  category: string
  sub_category: string
  sub_category_description: string
  threat_level: 'critical' | 'high' | 'medium' | 'low' | 'info'
  event_time: string
  recommendation: string
  event_info: string
  // Platform 扩展字段
  pod_id?: string
  cluster_name?: string
  namespace?: string
  pod_ip?: string
}

export type ThreatLevel = 'critical' | 'high' | 'medium' | 'low' | 'info'
