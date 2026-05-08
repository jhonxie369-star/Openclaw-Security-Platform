import request from '@/utils/request'

export interface AgentRelease {
  id: number
  version: string
  tgz_filename: string
  tgz_size: number
  sha256: string
  release_notes: string | null
  is_latest: boolean
  uploaded_by: string | null
  created_at: string
}

export interface RolloutResult {
  ok: boolean
  target_version: string
  affected: number
  pods: Array<{ pod_id: string; display_name?: string }>
}

export interface RolloutOptions {
  target_pods?: string[]    // 白名单模式：只推给这些 pod_id/agent_id
  only_online?: boolean     // 仅推给在线机器（target_pods 为空时生效）
  exclude_pods?: string[]   // 排除名单（target_pods 为空时生效）
}

export const getAgentReleases = () =>
  request.get<AgentRelease[]>('/api/v1/platform/agent-releases')

export const uploadAgentRelease = async (
  file: File,
  version: string,
  releaseNotes: string,
  setLatest: boolean,
): Promise<{ release: AgentRelease }> => {
  const form = new FormData()
  form.append('version', version)
  form.append('release_notes', releaseNotes || '')
  form.append('set_latest', String(setLatest))
  form.append('file', file)
  const res = await fetch('/api/v1/platform/agent-releases', {
    method: 'POST',
    body: form,
    credentials: 'include',
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: 'upload failed' }))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export const setReleaseLatest = (version: string, isLatest: boolean) =>
  request.put(`/api/v1/platform/agent-releases/${encodeURIComponent(version)}/latest`, { is_latest: isLatest })

export const deleteAgentRelease = (version: string) =>
  request.delete(`/api/v1/platform/agent-releases/${encodeURIComponent(version)}`)

export const setMachineTargetVersion = (podId: string, targetVersion: string | null) =>
  request.put(`/api/v1/platform/machines/${encodeURIComponent(podId)}/target-version`, { target_version: targetVersion })

export const rolloutVersion = (
  version: string,
  options?: RolloutOptions,
) =>
  request.post<RolloutResult>(`/api/v1/platform/agent-releases/${encodeURIComponent(version)}/rollout`, options || {})
