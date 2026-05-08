import { useState, useEffect, useMemo } from 'react'
import { Alert, Badge, Button, Card, Col, Descriptions, Drawer, Empty, Input, Modal, Popconfirm, Radio, Row, Select, Space, Statistic, Table, Tabs, Tag, Typography, message } from 'antd'
import { DatabaseOutlined, DeleteOutlined, SafetyCertificateOutlined, TagsOutlined, ThunderboltOutlined, WarningOutlined, AppstoreOutlined, ClusterOutlined } from '@ant-design/icons'
import { getMachineList } from '@/api/threat'
import { getEffectiveGuardPolicy, type EffectiveGuardPolicy, type EffectiveGuardRule, type OpPoint, type RuleEngine, type RuleSeverity } from '@/api/guardRules'
import type { MachineInfo } from '@/types/dashboard'
import { getAgentReleases, setMachineTargetVersion, type AgentRelease } from '@/api/agentReleases'
import { getEffectivePoliciesForMachine, deleteMachine, getAllPolicyBindings, getMachineLabels, updateMachineLabels, bulkUpdateMachineLabels, type EffectivePolicyForPod, type PolicyBindingWithPolicy } from '@/api/policies'
import dayjs from 'dayjs'
import utc from 'dayjs/plugin/utc'
import timezone from 'dayjs/plugin/timezone'

dayjs.extend(utc)
dayjs.extend(timezone)
import styles from './index.module.less'

const { Text } = Typography

const OP_POINTS: OpPoint[] = ['exec', 'write', 'edit']

const opText: Record<OpPoint, string> = {
  exec: '命令执行',
  write: '文件写入',
  edit: '文件编辑',
}

const opColor: Record<OpPoint, string> = {
  exec: 'geekblue',
  write: 'cyan',
  edit: 'purple',
}

const engineText: Record<RuleEngine, string> = {
  regex: '正则',
  keyword: '关键字',
  ast: 'AST',
  llm: 'LLM',
  hybrid: '混合',
  custom: '自定义',
}

const severityColor: Record<RuleSeverity, string> = {
  critical: 'red',
  high: 'orange',
  medium: 'gold',
  low: 'blue',
}

const severityText: Record<RuleSeverity, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
}

const upgradeStatusColor: Record<string, string> = {
  pending: 'processing',
  downloading: 'processing',
  verifying: 'processing',
  installing: 'processing',
  ready: 'warning',
  success: 'success',
  failed: 'error',
  skipped: 'default',
}

const upgradeStatusText: Record<string, string> = {
  pending: '待下发',
  downloading: '下载中',
  verifying: '校验中',
  installing: '安装中',
  ready: '已安装（等 gateway 重启）',
  success: '已升级',
  failed: '失败',
  skipped: '已跳过',
}

const MachineManagement = () => {
  const [pods, setPods] = useState<MachineInfo[]>([])
  const [allBindings, setAllBindings] = useState<PolicyBindingWithPolicy[]>([])
  const [loading, setLoading] = useState(true)
  const [effectivePolicy, setEffectivePolicy] = useState<EffectiveGuardPolicy | null>(null)
  const [effectiveLoading, setEffectiveLoading] = useState(false)
  const [effectivePolicyDetail, setEffectivePolicyDetail] = useState<EffectivePolicyForPod | null>(null)
  const [releases, setReleases] = useState<AgentRelease[]>([])
  const [targetModalPod, setTargetModalPod] = useState<MachineInfo | null>(null)
  const [targetVersion, setTargetVersion] = useState<string | null>(null)
  const [savingTarget, setSavingTarget] = useState(false)
  const [effectiveModalOpen, setEffectiveModalOpen] = useState(false)
  const [labelsModalPod, setLabelsModalPod] = useState<MachineInfo | null>(null)
  const [labelsData, setLabelsData] = useState<{ system: Record<string, string>; user: Record<string, string> } | null>(null)
  const [labelsDraft, setLabelsDraft] = useState<Array<{ key: string; value: string }>>([])
  const [savingLabels, setSavingLabels] = useState(false)

  // 批量选中 + 批量打标签
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([])
  const [bulkLabelsOpen, setBulkLabelsOpen] = useState(false)
  const [bulkLabelsDraft, setBulkLabelsDraft] = useState<Array<{ key: string; value: string }>>([{ key: '', value: '' }])
  const [bulkMode, setBulkMode] = useState<'merge' | 'replace'>('merge')
  const [bulkSaving, setBulkSaving] = useState(false)

  const [selectedStatus, setSelectedStatus] = useState<'all' | 'active' | 'inactive'>('all')
  const [selectedLabels, setSelectedLabels] = useState<string[]>([])  // 形如 ['role=web', 'env=prod']
  const [keyword, setKeyword] = useState('')

  useEffect(() => {
    fetchData()
    // 加载 releases 供"指定目标版本"选择
    getAgentReleases().then(data => setReleases(Array.isArray(data) ? data : [])).catch(() => {})
  }, [])

  const fetchData = async () => {
    try {
      setLoading(true)
      const [podsData, bindingsData] = await Promise.all([
        getMachineList().then(d => Array.isArray(d) ? d : []),
        getAllPolicyBindings().catch(() => [] as PolicyBindingWithPolicy[]),
      ])
      setPods(podsData)
      setAllBindings(bindingsData)
    } catch (error) {
      console.error('Failed to fetch data:', error)
    } finally {
      setLoading(false)
    }
  }

  // 筛选逻辑：关键字 + 状态 + 标签 selector
  const filteredPods = pods.filter(pod => {
    if (selectedStatus !== 'all' && pod.status !== selectedStatus) return false
    if (selectedLabels.length > 0) {
      const labels = pod.labels || {}
      const labelOk = selectedLabels.every(sel => {
        const [k, v] = sel.split('=')
        return labels[k] === v
      })
      if (!labelOk) return false
    }
    if (keyword.trim()) {
      const kw = keyword.trim().toLowerCase()
      const haystack = [
        pod.display_name, pod.hostname, pod.pod_id, pod.agent_id, pod.pod_ip,
        ...Object.entries(pod.labels || {}).map(([k, v]) => `${k}=${v}`),
      ].map(s => String(s || '').toLowerCase()).join(' ')
      if (!haystack.includes(kw)) return false
    }
    return true
  })

  // 统计数据（基于筛选结果）
  const totalPods = filteredPods.length
  const activePods = filteredPods.filter(p => p.status === 'active').length
  const totalEvents = filteredPods.reduce((s, p) => s + (p.event_count || 0), 0)
  const criticalEvents = filteredPods.reduce((s, p) => s + (p.critical_count || 0), 0)
  const blockingPods = filteredPods.filter(p => p.guard_policy_applied && p.guard_block_on_violation).length
  const monitorPods = filteredPods.filter(p => p.guard_policy_applied && !p.guard_block_on_violation).length
  const notAppliedPods = filteredPods.filter(p => p.guard_last_policy_at && !p.guard_policy_applied).length

  // 聚合所有机器的标签选项（形如 'role=web'）
  const allLabelOptions = useMemo(() => {
    const set = new Set<string>()
    for (const pod of pods) {
      for (const [k, v] of Object.entries(pod.labels || {})) {
        // 过滤系统标签
        if (['cluster', 'env', 'hostname', 'os'].includes(k)) continue
        set.add(`${k}=${v}`)
      }
    }
    return Array.from(set).sort().map(s => ({ value: s, label: s }))
  }, [pods])

  // 计算每台机器命中的策略
  const getPoliciesForPod = (pod: MachineInfo): PolicyBindingWithPolicy[] => {
    const groupKey = `${pod.cluster_name || 'default'}/${pod.namespace || 'default'}`
    const idents = [pod.agent_id, pod.pod_id, pod.display_name].filter(Boolean) as string[]
    const seen = new Set<string>()
    const matched: PolicyBindingWithPolicy[] = []
    for (const b of allBindings) {
      if (!b.policy_enabled) continue
      let hit = false
      if (b.target_type === 'all') hit = true
      else if (b.target_type === 'machine') hit = b.target_value !== null && idents.includes(b.target_value)
      else if (b.target_type === 'group') hit = b.target_value === groupKey
      if (hit && !seen.has(b.policy_id)) {
        seen.add(b.policy_id)
        matched.push(b)
      }
    }
    return matched
  }

  const openEffectivePolicy = async (pod: MachineInfo) => {
    setEffectiveModalOpen(true)
    setEffectivePolicy(null)
    setEffectivePolicyDetail(null)
    setEffectiveLoading(true)
    try {
      const identity = pod.agent_id || pod.pod_id
      const [effective, policies] = await Promise.all([
        getEffectiveGuardPolicy(identity),
        getEffectivePoliciesForMachine(identity).catch(() => null),
      ])
      setEffectivePolicy(effective)
      setEffectivePolicyDetail(policies)
    } catch (error) {
      console.error('Failed to fetch effective guard policy:', error)
    } finally {
      setEffectiveLoading(false)
    }
  }

  const handleDeletePod = async (pod: MachineInfo) => {
    try {
      const force = pod.status === 'active'
      await deleteMachine(pod.pod_id, force)
      message.success(`已删除机器 ${pod.display_name || pod.pod_id}`)
      await fetchData()
    } catch (err: any) {
      const msg = err?.response?.data?.error || err?.message || '删除失败'
      message.error(msg)
    }
  }

  const openLabelsEditor = async (pod: MachineInfo) => {
    setLabelsModalPod(pod)
    setLabelsData(null)
    setLabelsDraft([])
    try {
      const data = await getMachineLabels(pod.pod_id)
      setLabelsData({ system: data.system_labels, user: data.user_labels })
      setLabelsDraft(Object.entries(data.user_labels).map(([key, value]) => ({ key, value })))
    } catch (err: any) {
      message.error('加载标签失败')
    }
  }

  const saveLabels = async () => {
    if (!labelsModalPod) return
    const obj: Record<string, string> = {}
    for (const { key, value } of labelsDraft) {
      const k = key.trim()
      if (!k) continue
      if (!/^[a-z][a-z0-9_.\-]{0,62}$/.test(k)) {
        message.error(`非法标签 key：${k}（小写字母开头，仅 a-z 0-9 . _ -）`)
        return
      }
      obj[k] = value.trim()
    }
    setSavingLabels(true)
    try {
      await updateMachineLabels(labelsModalPod.pod_id, obj)
      message.success('标签已保存')
      setLabelsModalPod(null)
      await fetchData()
    } catch (err: any) {
      const msg = err?.response?.data?.error || err?.message || '保存失败'
      message.error(msg)
    } finally {
      setSavingLabels(false)
    }
  }

  const openBulkLabels = () => {
    if (selectedRowKeys.length === 0) {
      message.warning('请先勾选要打标签的机器')
      return
    }
    setBulkLabelsDraft([{ key: '', value: '' }])
    setBulkMode('merge')
    setBulkLabelsOpen(true)
  }

  const saveBulkLabels = async () => {
    const obj: Record<string, string> = {}
    for (const { key, value } of bulkLabelsDraft) {
      const k = key.trim()
      if (!k) continue
      if (!/^[a-z][a-z0-9_.\-]{0,62}$/.test(k)) {
        message.error(`非法标签 key：${k}（小写字母开头，仅 a-z 0-9 . _ -）`)
        return
      }
      obj[k] = value.trim()
    }
    if (Object.keys(obj).length === 0) {
      message.warning('请至少填一个标签')
      return
    }
    setBulkSaving(true)
    try {
      const res = await bulkUpdateMachineLabels(
        selectedRowKeys.map(k => String(k)),
        obj,
        bulkMode,
      )
      message.success(`已为 ${res.affected} 台机器${bulkMode === 'merge' ? '追加/更新' : '整体替换'}标签`)
      setBulkLabelsOpen(false)
      setSelectedRowKeys([])
      await fetchData()
    } catch (err: any) {
      const msg = err?.response?.data?.error || err?.message || '保存失败'
      message.error(msg)
    } finally {
      setBulkSaving(false)
    }
  }

  const openTargetVersion = (pod: MachineInfo) => {
    setTargetModalPod(pod)
    setTargetVersion(pod.guard_target_version || null)
  }

  const saveTargetVersion = async () => {
    if (!targetModalPod) return
    setSavingTarget(true)
    try {
      await setMachineTargetVersion(targetModalPod.pod_id, targetVersion)
      message.success(targetVersion ? `目标版本已设为 ${targetVersion}` : '已清除目标版本')
      setTargetModalPod(null)
      await fetchData()
    } catch {
      message.error('设置失败')
    } finally {
      setSavingTarget(false)
    }
  }

  const ruleColumns = [
    {
      title: '规则',
      key: 'name',
      width: 220,
      render: (_: unknown, rule: EffectiveGuardRule) => (
        <Space direction="vertical" size={0}>
          <Text strong>{rule.name || rule.id}</Text>
          <Text type="secondary" code style={{ fontSize: 11 }}>{rule.id}</Text>
        </Space>
      ),
    },
    {
      title: '引擎',
      dataIndex: 'engine',
      key: 'engine',
      width: 80,
      render: (engine: RuleEngine) => <Tag color="blue">{engineText[engine]}</Tag>,
    },
    {
      title: '级别',
      dataIndex: 'severity',
      key: 'severity',
      width: 80,
      render: (severity: RuleSeverity) => <Tag color={severityColor[severity]}>{severityText[severity]}</Tag>,
    },
    { title: '分类', dataIndex: 'category', key: 'category', width: 140 },
    {
      title: '作用点',
      dataIndex: 'applies_to',
      key: 'applies_to',
      width: 180,
      render: (apps: OpPoint[]) => (
        <Space size={2} wrap>
          {apps.map(op => <Tag key={op} color={opColor[op]} style={{ fontSize: 11 }}>{op}</Tag>)}
        </Space>
      ),
    },
    { title: '原因', dataIndex: 'reason', key: 'reason', ellipsis: true },
  ]

  const renderRuleTable = (rules: EffectiveGuardRule[]) => (
    rules.length === 0
      ? <Empty description="该 hook 点下无生效规则" image={Empty.PRESENTED_IMAGE_SIMPLE} />
      : <Table size="small" rowKey="id" columns={ruleColumns} dataSource={rules} pagination={{ pageSize: 5 }} />
  )

  const podColumns = [
    {
      title: '机器',
      key: 'machine',
      width: 240,
      fixed: 'left' as const,
      render: (_: unknown, pod: MachineInfo) => (
        <Space direction="vertical" size={0}>
          <Space size={4}>
            <Text strong style={{ fontSize: 13 }}>{pod.display_name || pod.hostname || pod.pod_id}</Text>
            <Tag
              color={pod.status === 'active' ? 'success' : 'default'}
              style={{ margin: 0, fontSize: 11, padding: '0 6px' }}
            >
              {pod.status === 'active' ? '在线' : '离线'}
            </Tag>
          </Space>
          <Text type="secondary" code style={{ fontSize: 10 }} copyable={{ tooltips: false, text: pod.agent_id || pod.pod_id }}>
            {pod.agent_id || pod.pod_id}
          </Text>
        </Space>
      ),
    },
    {
      title: '集群 / 命名空间',
      key: 'cluster_ns',
      width: 180,
      render: (_: unknown, pod: MachineInfo) => (
        <Space direction="vertical" size={0}>
          <Text style={{ fontSize: 12 }}>{pod.cluster_name || '-'} / {pod.namespace || '-'}</Text>
          <Text type="secondary" style={{ fontSize: 11 }}>{pod.pod_ip || '-'}</Text>
        </Space>
      ),
    },
    {
      title: '运行模式',
      key: 'mode',
      width: 110,
      render: (_: unknown, pod: MachineInfo) => {
        if (!pod.guard_last_policy_at) return <Tag color="default">未接入</Tag>
        if (!pod.guard_policy_applied) return <Tag color="orange">未生效</Tag>
        if (pod.guard_block_on_violation) return <Tag color="red">监控+阻断</Tag>
        return <Tag color="blue">仅监控</Tag>
      },
    },
    {
      title: '规则 / 事件',
      key: 'rules_events',
      width: 140,
      render: (_: unknown, pod: MachineInfo) => (
        <Space direction="vertical" size={0}>
          <Space size={8}>
            <Text type="secondary" style={{ fontSize: 11 }}>规则</Text>
            <Text strong>{pod.guard_rule_count ?? 0}</Text>
          </Space>
          <Space size={8}>
            <Text type="secondary" style={{ fontSize: 11 }}>事件</Text>
            <Text strong>{pod.event_count || 0}</Text>
            {pod.critical_count > 0 && (
              <Tag color="red" style={{ margin: 0, fontSize: 10, padding: '0 4px' }}>严重 {pod.critical_count}</Tag>
            )}
          </Space>
        </Space>
      ),
    },
    {
      title: '标签',
      key: 'labels',
      width: 200,
      render: (_: unknown, pod: MachineInfo) => {
        const labels = pod.labels || {}
        const entries = Object.entries(labels).filter(([k]) => !['cluster', 'env', 'hostname', 'os'].includes(k))
        if (entries.length === 0) return <Text type="secondary" style={{ fontSize: 11 }}>-</Text>
        return (
          <Space size={2} wrap style={{ maxWidth: 190 }}>
            {entries.slice(0, 2).map(([k, v]) => (
              <Tag key={k} color="geekblue" style={{ margin: 0, fontSize: 11 }}>{k}={v}</Tag>
            ))}
            {entries.length > 2 && <Text type="secondary" style={{ fontSize: 11 }}>+{entries.length - 2}</Text>}
          </Space>
        )
      },
    },
    {
      title: '绑定策略',
      key: 'bound_policies',
      width: 180,
      render: (_: unknown, pod: MachineInfo) => {
        const bound = getPoliciesForPod(pod)
        if (bound.length === 0) return <Tag color="orange" style={{ margin: 0 }}>无</Tag>
        return (
          <Space size={2} wrap style={{ maxWidth: 170 }}>
            {bound.slice(0, 2).map(p => (
              <Tag
                key={p.policy_id}
                color={p.default_mode === 'enforce' ? 'red' : 'blue'}
                style={{ margin: 0, fontSize: 11 }}
              >
                {p.policy_name}
              </Tag>
            ))}
            {bound.length > 2 && <Text type="secondary" style={{ fontSize: 11 }}>+{bound.length - 2}</Text>}
          </Space>
        )
      },
    },
    {
      title: 'Agent 版本',
      key: 'agent_version',
      width: 140,
      render: (_: unknown, pod: MachineInfo) => (
        <Space direction="vertical" size={0}>
          <Text code style={{ fontSize: 11 }}>{pod.guard_plugin_version || '-'}</Text>
          {pod.guard_target_version && pod.guard_target_version !== pod.guard_plugin_version && (
            <Space size={4}>
              <Text type="secondary" style={{ fontSize: 10 }}>→</Text>
              <Text code style={{ fontSize: 10, color: '#d48806' }}>{pod.guard_target_version}</Text>
            </Space>
          )}
          {pod.guard_upgrade_status && pod.guard_upgrade_status !== 'success' && (
            <Badge
              status={upgradeStatusColor[pod.guard_upgrade_status] as any}
              text={<Text style={{ fontSize: 10 }}>{upgradeStatusText[pod.guard_upgrade_status] || pod.guard_upgrade_status}</Text>}
            />
          )}
        </Space>
      ),
    },
    {
      title: '最后心跳',
      dataIndex: 'last_heartbeat',
      key: 'last_heartbeat',
      width: 170,
      render: (time: string) => {
        if (!time) return <Text type="secondary">-</Text>
        const d = dayjs(time).utcOffset(480)  // +08:00 北京
        const diffSec = dayjs().diff(dayjs(time), 'second')
        let ago = ''
        if (diffSec < 60) ago = `${diffSec} 秒前`
        else if (diffSec < 3600) ago = `${Math.floor(diffSec / 60)} 分钟前`
        else if (diffSec < 86400) ago = `${Math.floor(diffSec / 3600)} 小时前`
        else ago = `${Math.floor(diffSec / 86400)} 天前`
        const fresh = diffSec < 300
        return (
          <Space direction="vertical" size={0}>
            <Text style={{ fontSize: 11 }}>{d.format('YYYY/MM/DD HH:mm:ss')}</Text>
            {!fresh && <Text type="secondary" style={{ fontSize: 10 }}>{ago}</Text>}
          </Space>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      fixed: 'right' as const,
      width: 240,
      render: (_: unknown, pod: MachineInfo) => (
        <Space size={4}>
          <Button size="small" icon={<SafetyCertificateOutlined />} onClick={() => openEffectivePolicy(pod)}>策略</Button>
          <Button size="small" icon={<TagsOutlined />} onClick={() => openLabelsEditor(pod)}>标签</Button>
          <Button size="small" icon={<ThunderboltOutlined />} onClick={() => openTargetVersion(pod)}>版本</Button>
          <Popconfirm
            title={pod.status === 'active' ? '该机器仍在线（5 分钟内有心跳）' : '删除离线机器'}
            description={
              pod.status === 'active'
                ? '强制删除后该机器若再次 heartbeat 会自动重新注册。'
                : '删除后历史事件仍保留，机器记录从列表消失。'
            }
            okText="删除"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => handleDeletePod(pod)}
          >
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div className={styles.machineManagement}>
      <div className={styles.headerSection}>
        <h2 className={styles.pageTitle}>机器管理</h2>
        <p className={styles.pageSubtitle}>
          Openclaw 管辖下的所有机器，统一策略下发与版本管理
        </p>
      </div>

      {/* 筛选器 */}
      <Card className={styles.filterCard}>
        <Space size="middle" wrap style={{ width: '100%' }}>
          <Input
            placeholder="搜索机器名 / agent_id / IP"
            value={keyword}
            onChange={e => setKeyword(e.target.value)}
            allowClear
            style={{ width: 260 }}
          />
          <Select
            value={selectedStatus}
            onChange={setSelectedStatus}
            style={{ width: 120 }}
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'active', label: '在线' },
              { value: 'inactive', label: '离线' },
            ]}
          />
          <Select
            mode="multiple"
            placeholder="按标签筛选（如 role=web）"
            value={selectedLabels}
            onChange={setSelectedLabels}
            style={{ minWidth: 320, maxWidth: 560 }}
            options={allLabelOptions}
            maxTagCount="responsive"
            allowClear
          />
          {(keyword || selectedStatus !== 'all' || selectedLabels.length > 0) && (
            <Button type="link" size="small" onClick={() => {
              setKeyword(''); setSelectedStatus('all'); setSelectedLabels([])
            }}>清空筛选</Button>
          )}
        </Space>
      </Card>

      {/* 统计卡片 */}
      <Row gutter={16} style={{ marginTop: 16 }}>
        <Col span={6}>
          <Card>
            <Statistic
              title="机器总数"
              value={totalPods}
              prefix={<DatabaseOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="在线机器"
              value={activePods}
              prefix={<ClusterOutlined />}
              valueStyle={{ color: '#3f8600' }}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="总事件数"
              value={totalEvents}
              prefix={<WarningOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="严重事件"
              value={criticalEvents}
              prefix={<WarningOutlined />}
              valueStyle={{ color: '#cf1322' }}
            />
          </Card>
        </Col>
      </Row>

      <Alert
        type="info"
        showIcon
        style={{ marginTop: 16 }}
        message={`策略运行态：阻断 ${blockingPods} 台 / 监控 ${monitorPods} 台 / 未下发 ${notAppliedPods} 台`}
        description="阻断模式表示该机器已应用平台策略且命中阻断开启；监控模式表示规则仍检测并上报审计，但不会拦截执行；未下发表示当前策略目标没有命中这台机器，平台动态规则不会发给它。"
      />

      {/* 机器列表 */}
      <Card
        title={
          <Space>
            <span>机器列表</span>
            {selectedRowKeys.length > 0 && (
              <Tag color="blue" style={{ margin: 0 }}>已选 {selectedRowKeys.length} 台</Tag>
            )}
          </Space>
        }
        style={{ marginTop: 16 }}
        extra={
          <Space>
            <Button
              icon={<TagsOutlined />}
              disabled={selectedRowKeys.length === 0}
              onClick={openBulkLabels}
            >
              批量打标签
            </Button>
            {selectedRowKeys.length > 0 && (
              <Button type="link" onClick={() => setSelectedRowKeys([])}>清空选择</Button>
            )}
          </Space>
        }
      >
        <Table
          dataSource={filteredPods}
          rowKey={r => r.agent_id || r.pod_id}
          loading={loading}
          columns={podColumns}
          pagination={{ pageSize: 10 }}
          scroll={{ x: 1450 }}
          size="small"
          rowSelection={{
            selectedRowKeys,
            onChange: setSelectedRowKeys,
            preserveSelectedRowKeys: true,
          }}
        />
      </Card>

      <Drawer
        title={<Space><SafetyCertificateOutlined />机器当前生效策略</Space>}
        open={effectiveModalOpen}
        onClose={() => setEffectiveModalOpen(false)}
        width={Math.min(960, Math.floor(window.innerWidth * 0.8))}
      >
        {effectivePolicy ? (
          <EffectivePolicyPanel policy={effectivePolicy} detail={effectivePolicyDetail} renderRuleTable={renderRuleTable} />
        ) : (
          <Table loading={effectiveLoading} dataSource={[]} columns={[]} pagination={false} />
        )}
      </Drawer>

      <Modal
        title={targetModalPod ? `设置目标版本：${targetModalPod.display_name || targetModalPod.pod_id}` : '设置目标版本'}
        open={Boolean(targetModalPod)}
        onOk={saveTargetVersion}
        onCancel={() => setTargetModalPod(null)}
        confirmLoading={savingTarget}
        okText="保存"
      >
        {targetModalPod && (
          <Space direction="vertical" style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              message={`当前版本：${targetModalPod.guard_plugin_version || '未知'} · 升级会中断当前 AI 任务`}
              description="保存后该机器下一次 heartbeat 时会收到升级指令，自动下载并安装新版本。OpenClaw gateway 在安装完成后会自动重启加载（这是 OpenClaw 的设计行为，平台无法抑制）。正在运行的 AI 任务会被中断，建议避开业务高峰期，或先提示机器使用者。选择空值可清除目标版本。"
            />
            <Select
              style={{ width: '100%' }}
              allowClear
              placeholder="选择目标版本（为空则清除）"
              value={targetVersion}
              onChange={setTargetVersion}
              options={releases.map(r => ({
                value: r.version,
                label: r.is_latest ? `${r.version}（最新）` : r.version,
              }))}
            />
          </Space>
        )}
      </Modal>

      {/* ========== 标签编辑 Modal ========== */}
      <Modal
        title={labelsModalPod ? `管理标签：${labelsModalPod.display_name || labelsModalPod.pod_id}` : '管理标签'}
        open={Boolean(labelsModalPod)}
        onOk={saveLabels}
        onCancel={() => setLabelsModalPod(null)}
        confirmLoading={savingLabels}
        okText="保存"
        width={640}
      >
        {labelsData && (
          <Space direction="vertical" style={{ width: '100%' }} size="middle">
            <Alert
              type="info"
              showIcon
              message="标签用途"
              description="给机器打标签（如 role=web、tier=prod）后，可在策略绑定里用 label selector 精确命中一组机器。系统标签（cluster/env/os/hostname）由平台自动维护，无法编辑。"
            />

            <Card size="small" title="系统标签（只读）">
              <Space wrap size={4}>
                {Object.entries(labelsData.system).map(([k, v]) => (
                  <Tag key={k} color="default">{k}={v}</Tag>
                ))}
              </Space>
            </Card>

            <Card size="small" title={<Space>用户标签<Text type="secondary">· 可添加/修改/删除</Text></Space>}>
              <Space direction="vertical" style={{ width: '100%' }} size={8}>
                {labelsDraft.map((item, idx) => (
                  <Space key={idx} style={{ width: '100%' }}>
                    <input
                      placeholder="key（小写字母 . _ -）"
                      value={item.key}
                      onChange={e => {
                        const next = [...labelsDraft]
                        next[idx].key = e.target.value
                        setLabelsDraft(next)
                      }}
                      style={{ width: 180, padding: '4px 8px', border: '1px solid #d9d9d9', borderRadius: 4 }}
                    />
                    <Text type="secondary">=</Text>
                    <input
                      placeholder="value"
                      value={item.value}
                      onChange={e => {
                        const next = [...labelsDraft]
                        next[idx].value = e.target.value
                        setLabelsDraft(next)
                      }}
                      style={{ width: 240, padding: '4px 8px', border: '1px solid #d9d9d9', borderRadius: 4 }}
                    />
                    <Button
                      size="small"
                      type="link"
                      danger
                      onClick={() => setLabelsDraft(labelsDraft.filter((_, i) => i !== idx))}
                    >删除</Button>
                  </Space>
                ))}
                <Button
                  type="dashed"
                  block
                  onClick={() => setLabelsDraft([...labelsDraft, { key: '', value: '' }])}
                >+ 添加标签</Button>
              </Space>
            </Card>
          </Space>
        )}
      </Modal>

      {/* ========== 批量打标签 Modal ========== */}
      <Modal
        title={`批量打标签（已选 ${selectedRowKeys.length} 台）`}
        open={bulkLabelsOpen}
        onOk={saveBulkLabels}
        onCancel={() => setBulkLabelsOpen(false)}
        confirmLoading={bulkSaving}
        okText="保存"
        width={640}
      >
        <Space direction="vertical" style={{ width: '100%' }} size="middle">
          <Alert
            type="info"
            showIcon
            message={
              bulkMode === 'merge'
                ? '追加/更新：在现有标签基础上加或覆盖同名 key，不删除其他 key'
                : '整体替换：用户标签会被整体替换为下方填写的内容（系统标签 cluster/env/os/hostname 始终保留）'
            }
          />

          <Space>
            <Text>模式：</Text>
            <Radio.Group value={bulkMode} onChange={e => setBulkMode(e.target.value)}>
              <Radio value="merge">追加/更新</Radio>
              <Radio value="replace">整体替换</Radio>
            </Radio.Group>
          </Space>

          <Card size="small" title="标签列表">
            <Space direction="vertical" style={{ width: '100%' }} size={8}>
              {bulkLabelsDraft.map((item, idx) => (
                <Space key={idx} style={{ width: '100%' }}>
                  <Input
                    placeholder="key（小写字母 . _ -）"
                    value={item.key}
                    onChange={e => {
                      const next = [...bulkLabelsDraft]
                      next[idx].key = e.target.value
                      setBulkLabelsDraft(next)
                    }}
                    style={{ width: 220 }}
                  />
                  <Text type="secondary">=</Text>
                  <Input
                    placeholder="value"
                    value={item.value}
                    onChange={e => {
                      const next = [...bulkLabelsDraft]
                      next[idx].value = e.target.value
                      setBulkLabelsDraft(next)
                    }}
                    style={{ width: 260 }}
                  />
                  <Button
                    size="small"
                    type="link"
                    danger
                    onClick={() => setBulkLabelsDraft(bulkLabelsDraft.filter((_, i) => i !== idx))}
                  >删除</Button>
                </Space>
              ))}
              <Button
                type="dashed"
                block
                onClick={() => setBulkLabelsDraft([...bulkLabelsDraft, { key: '', value: '' }])}
              >+ 添加标签</Button>
            </Space>
          </Card>
        </Space>
      </Modal>
    </div>
  )
}

/* ================== 生效策略面板（按 op 分 Tab） ================== */

function EffectivePolicyPanel({
  policy, detail, renderRuleTable,
}: {
  policy: EffectiveGuardPolicy
  detail: EffectivePolicyForPod | null
  renderRuleTable: (rules: EffectiveGuardRule[]) => JSX.Element
}) {
  const rulesByOp = useMemo(() => {
    const map: Record<OpPoint, EffectiveGuardRule[]> = { exec: [], write: [], edit: [] }
    for (const rule of policy.rules || []) {
      for (const op of rule.applies_to || []) {
        if (op in map) map[op].push(rule)
      }
    }
    return map
  }, [policy.rules])

  return (
    <Space direction="vertical" style={{ width: '100%' }} size="middle">
      <Alert
        type={policy.applied ? (policy.has_enforce ? 'warning' : 'info') : 'error'}
        showIcon
        message={policy.applied ? (policy.has_enforce ? '当前已生效，含阻断规则' : '当前已生效，仅监控模式') : '当前无生效策略'}
        description="按该机器的 agent_id 实时计算最新策略。机器下次 heartbeat 后本地规则将与此处一致。Agent 侧无本地规则，全部规则来自平台下发。"
      />

      {detail && detail.policies.length > 0 && (
        <Card
          size="small"
          title={<Space><AppstoreOutlined /><span>绑定的策略（{detail.policies.length}）</span></Space>}
        >
          <Space direction="vertical" size={4} style={{ width: '100%' }}>
            {detail.policies.map(p => (
              <Space key={p.policy_id}>
                <Tag color="blue">{p.policy_id}</Tag>
                <Text>{p.name}</Text>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  · {(p.rule_ids || []).length} 条规则
                  {p.default_mode === 'enforce' ? ' · 监控+阻断' : ' · 仅监控'}
                  {p.is_builtin ? ' · 内置' : ''}
                </Text>
              </Space>
            ))}
          </Space>
        </Card>
      )}

      <Descriptions
        size="small"
        bordered
        column={{ xs: 1, sm: 1, md: 2, lg: 2 }}
        labelStyle={{ width: 120, whiteSpace: 'nowrap' }}
      >
        <Descriptions.Item label="机器名">{policy.display_name || policy.hostname || policy.pod_id}</Descriptions.Item>
        <Descriptions.Item label="Agent ID">
          <Text code copyable={{ text: policy.agent_id || policy.pod_id }}>{policy.agent_id || policy.pod_id}</Text>
        </Descriptions.Item>
        <Descriptions.Item label="集群/命名空间">{policy.cluster_name}/{policy.namespace}</Descriptions.Item>
        <Descriptions.Item label="当前 IP">
          <Space direction="vertical" size={0}>
            <Text>{policy.pod_ip || '-'}</Text>
            {policy.previous_pod_ip && policy.previous_pod_ip !== policy.pod_ip && (
              <Text type="warning" style={{ fontSize: 12 }}>原 IP: {policy.previous_pod_ip}</Text>
            )}
          </Space>
        </Descriptions.Item>
        <Descriptions.Item label="策略版本"><Text code style={{ fontSize: 11 }}>{policy.policy_version}</Text></Descriptions.Item>
        <Descriptions.Item label="规则摘要"><Text code style={{ fontSize: 11 }}>{policy.rule_digest}</Text></Descriptions.Item>
        <Descriptions.Item label="运行模式">
          {policy.applied
            ? (policy.has_enforce ? <Tag color="red">含阻断规则</Tag> : <Tag color="blue">仅监控</Tag>)
            : <Tag color="orange">未生效</Tag>}
        </Descriptions.Item>
        <Descriptions.Item label="阻断级别">
          <Space wrap size={4}>
            {policy.block_severity.map(severity => <Tag key={severity} color={severityColor[severity]}>{severityText[severity]}</Tag>)}
          </Space>
        </Descriptions.Item>
        <Descriptions.Item label="心跳间隔">{policy.heartbeat_interval} 秒</Descriptions.Item>
        <Descriptions.Item label="动态规则数">
          <Space size={4}>
            <Text strong>总 {policy.rule_count}</Text>
            <Text type="secondary">·</Text>
            {OP_POINTS.map(op => (
              <Tag key={op} color={opColor[op]} style={{ fontSize: 11 }}>{op}:{policy.rule_count_by_op?.[op] ?? 0}</Tag>
            ))}
          </Space>
        </Descriptions.Item>
      </Descriptions>

      <Tabs
        defaultActiveKey="exec"
        items={OP_POINTS.map(op => ({
          key: op,
          label: <Space><Tag color={opColor[op]}>{opText[op]}</Tag><Text type="secondary">{rulesByOp[op].length}</Text></Space>,
          children: renderRuleTable(rulesByOp[op]),
        }))}
      />
    </Space>
  )
}

export default MachineManagement
