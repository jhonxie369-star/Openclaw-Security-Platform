import request from '@/utils/request'
import type { ThreatEvent } from '@/types/threat'
import type { MachineInfo, ClusterOverview, ThreatQueryParams } from '@/types/dashboard'

// 获取威胁事件列表（支持 Pod 筛选）
export const getThreatList = async (params?: ThreatQueryParams): Promise<ThreatEvent[]> => {
  const queryString = new URLSearchParams(
    Object.entries(params || {})
      .filter(([_, v]) => v !== undefined)
      .map(([k, v]) => [k, String(v)])
  ).toString()

  const url = `/api/v1/platform/security-events${queryString ? `?${queryString}` : ''}`
  return request.get<ThreatEvent[]>(url)
}

// 获取 Pod 列表
export const getMachineList = async (): Promise<MachineInfo[]> => {
  return request.get<MachineInfo[]>('/api/v1/platform/machines')
}

// 获取全局威胁态势
export const getGlobalThreatOverview = async (hours?: number): Promise<ClusterOverview[]> => {
  const query = hours ? `?hours=${hours}` : ''
  return request.get<ClusterOverview[]>(`/api/v1/platform/threat-overview${query}`)
}

// 获取 7 天事件趋势
export const getSecurityEventStats = async () => {
  return request.get('/lm-securty/securityEventStats')
}

// 获取 Token 使用量
export const getTokenUsage = async () => {
  return request.get('/lm-securty/tokenUsage')
}

// 获取工具调用记录
export const getToolCall = async () => {
  return request.get('/lm-securty/toolCall')
}

// 获取 Gateway 认证日志
export const getGatewayAuthLogs = async () => {
  return request.get('/lm-securty/gatewayAuthLogs')
}
