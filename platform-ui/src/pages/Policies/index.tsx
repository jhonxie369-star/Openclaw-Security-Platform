import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Button, Card, Col, Empty, Form, Input, InputNumber,
  message, Modal, Pagination, Popconfirm, Radio, Row, Select, Space, Switch, Table, Tag, Tree, Typography,
} from 'antd'
import type { DataNode } from 'antd/es/tree'
import {
  AppstoreOutlined, DeleteOutlined, EditOutlined, PlusOutlined, ReloadOutlined,
  SafetyCertificateOutlined, ThunderboltOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'
import {
  createPolicy, deletePolicy, getPolicies, getPolicy, previewLabelSelector, replacePolicyBindings, updatePolicy,
  type Policy, type PolicyDetail, type PolicyMode, type SelectorPreviewResult, type Severity, type BindingTarget,
} from '@/api/policies'
import {
  getGuardRuleCategories, getGuardRules, getGuardTargets,
  type GuardRule, type GuardRuleCategory, type GuardTargets,
} from '@/api/guardRules'
import { getMachineList } from '@/api/threat'
import type { MachineInfo } from '@/types/dashboard'
import MachineSelector from '@/components/MachineSelector'

const { Text, Title, Paragraph } = Typography

const severityColor: Record<Severity, string> = {
  critical: 'red', high: 'orange', medium: 'gold', low: 'blue',
}

const severityText: Record<Severity, string> = {
  critical: '严重', high: '高危', medium: '中危', low: '低危',
}

type EditorMode = 'create' | 'edit'

interface PolicyFormValues {
  policy_id: string
  name: string
  description?: string
  rule_ids: string[]
  default_mode: PolicyMode
  rule_overrides: Record<string, PolicyMode>
  block_severity: Severity[]
  heartbeat_interval: number
  enabled: boolean
}

/* ================== 详情页辅助组件 ================== */

function PolicyStat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      <Text type="secondary" style={{ fontSize: 11 }}>{label}</Text>
      <div>{value}</div>
    </div>
  )
}

/** 规则列表按分类分组展示 + override 徽标 */
function PolicyRulesView({
  ruleIds, rules, overrides,
}: {
  ruleIds: string[]
  rules: GuardRule[]
  overrides: Record<string, PolicyMode>
}) {
  const byCategory = useMemo(() => {
    const map: Record<string, GuardRule[]> = {}
    for (const rid of ruleIds) {
      const r = rules.find(x => x.rule_id === rid)
      if (!r) continue
      const cat = r.category || 'other'
      if (!map[cat]) map[cat] = []
      map[cat].push(r)
    }
    return map
  }, [ruleIds, rules])

  const categoryLabels: Record<string, string> = {
    'reverse-shell': '反弹 Shell',
    'download-execute': '下载并执行',
    'system-destruction': '系统破坏',
    'credential-theft': '凭证窃取',
    'exfiltration': '数据外带',
    'persistence': '持久化',
    'privilege-escalation': '权限提升',
    'obfuscation': '混淆',
    'log-tampering': '日志篡改',
    'process-injection': '进程注入',
    'kernel-module': '内核模块',
    'firewall': '防火墙',
    'other': '其他',
  }

  const cats = Object.keys(byCategory).sort()
  if (cats.length === 0) return null

  return (
    <Space direction="vertical" style={{ width: '100%' }} size={10}>
      {cats.map(cat => (
        <div key={cat}>
          <div style={{ marginBottom: 6 }}>
            <Text strong style={{ fontSize: 13 }}>
              {categoryLabels[cat] || cat}
            </Text>
            <Text type="secondary" style={{ fontSize: 12, marginLeft: 8 }}>· {byCategory[cat].length} 条</Text>
          </div>
          <Space size={4} wrap>
            {byCategory[cat].map(r => {
              const override = overrides[r.rule_id]
              return (
                <Tag
                  key={r.rule_id}
                  color={override === 'enforce' ? 'red' : override === 'monitor' ? 'blue' : severityColor[r.severity]}
                  style={{ margin: 0 }}
                >
                  {r.name}
                  {override && (
                    <span style={{ marginLeft: 4, fontSize: 10, opacity: 0.85 }}>
                      [{override === 'enforce' ? '强制阻断' : '强制监控'}]
                    </span>
                  )}
                </Tag>
              )
            })}
          </Space>
        </div>
      ))}
    </Space>
  )
}

const Policies = () => {
  const [policies, setPolicies] = useState<Policy[]>([])
  const [policyKeyword, setPolicyKeyword] = useState('')
  const [policyPage, setPolicyPage] = useState(1)
  const POLICY_PAGE_SIZE = 10
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detail, setDetail] = useState<PolicyDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [detailLoading, setDetailLoading] = useState(false)

  const [editorOpen, setEditorOpen] = useState(false)
  const [editorMode, setEditorMode] = useState<EditorMode>('create')
  const [form] = Form.useForm<PolicyFormValues>()
  const [saving, setSaving] = useState(false)

  const [rules, setRules] = useState<GuardRule[]>([])
  const [categories, setCategories] = useState<GuardRuleCategory[]>([])
  const [targets, setTargets] = useState<GuardTargets>({ pods: [], groups: [] })
  const [podList, setPodList] = useState<MachineInfo[]>([])

  const [bindingsOpen, setBindingsOpen] = useState(false)
  const [bindingsDraft, setBindingsDraft] = useState<Array<{ target_type: BindingTarget; target_value?: string | null }>>([])
  const [bindingsSaving, setBindingsSaving] = useState(false)

  useEffect(() => { refreshPolicies() }, [])

  useEffect(() => {
    // 一次性加载规则、目标、完整机器列表
    Promise.all([getGuardRules(), getGuardRuleCategories(), getGuardTargets(), getMachineList().catch(() => [])])
      .then(([r, c, t, pods]) => {
        setRules(Array.isArray(r) ? r : [])
        setCategories(Array.isArray(c) ? c : [])
        setTargets(t || { pods: [], groups: [] })
        setPodList(Array.isArray(pods) ? pods : [])
      })
      .catch(console.error)
  }, [])

  useEffect(() => {
    if (selectedId) loadDetail(selectedId)
  }, [selectedId])

  const refreshPolicies = async () => {
    setLoading(true)
    try {
      const data = await getPolicies()
      setPolicies(data)
      if (data.length > 0 && !selectedId) setSelectedId(data[0].policy_id)
    } finally {
      setLoading(false)
    }
  }

  const loadDetail = async (id: string) => {
    setDetailLoading(true)
    try {
      setDetail(await getPolicy(id))
    } catch {
      setDetail(null)
    } finally {
      setDetailLoading(false)
    }
  }

  const openCreate = () => {
    setEditorMode('create')
    form.resetFields()
    form.setFieldsValue({
      policy_id: '',
      name: '',
      description: '',
      rule_ids: [],
      default_mode: 'monitor',
      rule_overrides: {},
      block_severity: ['critical'],
      heartbeat_interval: 30,
      enabled: true,
    })
    setEditorOpen(true)
  }

  const openEdit = (p: Policy | PolicyDetail) => {
    setEditorMode('edit')
    form.resetFields()
    form.setFieldsValue({
      policy_id: p.policy_id,
      name: p.name,
      description: p.description || '',
      rule_ids: p.rule_ids || [],
      default_mode: p.default_mode,
      rule_overrides: p.rule_overrides || {},
      block_severity: p.block_severity,
      heartbeat_interval: p.heartbeat_interval,
      enabled: p.enabled,
    })
    setEditorOpen(true)
  }

  const submitEditor = async () => {
    try {
      const values = await form.validateFields()
      setSaving(true)
      if (editorMode === 'create') {
        await createPolicy(values)
        message.success(`已创建策略 ${values.name}`)
      } else {
        const { policy_id, ...patch } = values
        await updatePolicy(policy_id, patch)
        message.success(`已更新策略 ${values.name}`)
      }
      setEditorOpen(false)
      await refreshPolicies()
      if (selectedId) await loadDetail(selectedId)
    } catch (err: any) {
      if (err?.errorFields) return
      const msg = err?.response?.data?.error || err?.message || '保存失败'
      message.error(msg)
    } finally {
      setSaving(false)
    }
  }

  const handleDeletePolicy = async (p: Policy) => {
    try {
      await deletePolicy(p.policy_id)
      message.success(`已删除策略 ${p.name}`)
      if (selectedId === p.policy_id) setSelectedId(null)
      await refreshPolicies()
    } catch (err: any) {
      const msg = err?.response?.data?.error || err?.message || '删除失败'
      message.error(msg)
    }
  }

  const openBindingsEditor = () => {
    if (!detail) return
    setBindingsDraft(
      detail.bindings.map(b => ({ target_type: b.target_type, target_value: b.target_value })),
    )
    setBindingsOpen(true)
  }

  const saveBindings = async () => {
    if (!detail) return
    setBindingsSaving(true)
    try {
      await replacePolicyBindings(detail.policy_id, bindingsDraft)
      message.success('已保存绑定')
      setBindingsOpen(false)
      await loadDetail(detail.policy_id)
      await refreshPolicies()
    } catch (err: any) {
      const msg = err?.response?.data?.error || err?.message || '保存失败'
      message.error(msg)
    } finally {
      setBindingsSaving(false)
    }
  }

  /* ===== 规则分组树（按 category 聚合） ===== */
  const ruleTreeNodes = useMemo<DataNode[]>(() => {
    const byCat: Record<string, GuardRule[]> = {}
    for (const rule of rules) {
      if (!rule.enabled || rule.status !== 'published') continue
      byCat[rule.category] = byCat[rule.category] || []
      byCat[rule.category].push(rule)
    }
    const catName = (code: string) => categories.find(c => c.code === code)?.name || code
    return Object.keys(byCat).sort().map(cat => ({
      title: <Space><Text strong>{catName(cat)}</Text><Text type="secondary">· {byCat[cat].length}</Text></Space>,
      key: `cat:${cat}`,
      selectable: false,
      children: byCat[cat].map(r => ({
        title: (
          <Space size={4}>
            <Text code style={{ fontSize: 11 }}>{r.rule_id}</Text>
            <Text>{r.name}</Text>
            <Tag color={severityColor[r.severity]} style={{ fontSize: 11 }}>{severityText[r.severity]}</Tag>
          </Space>
        ),
        key: r.rule_id,
        isLeaf: true,
      })),
    }))
  }, [rules, categories])

  const selectedPolicy = policies.find(p => p.policy_id === selectedId) || null

  // 策略列表：按关键字过滤 + 分页
  const filteredPolicies = useMemo(() => {
    const kw = policyKeyword.trim().toLowerCase()
    if (!kw) return policies
    return policies.filter(p =>
      p.policy_id.toLowerCase().includes(kw) ||
      (p.name || '').toLowerCase().includes(kw),
    )
  }, [policies, policyKeyword])

  const policyTotal = filteredPolicies.length
  const pagedPolicies = useMemo(() => {
    const start = (policyPage - 1) * POLICY_PAGE_SIZE
    return filteredPolicies.slice(start, start + POLICY_PAGE_SIZE)
  }, [filteredPolicies, policyPage])

  return (
    <div>
      <div style={{ marginBottom: 16, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <Title level={3} style={{ margin: 0 }}><AppstoreOutlined /> 策略管理</Title>
          <Text type="secondary">策略 = 规则集合 + 运行参数。一台机器可绑定多个策略，规则取并集下发。</Text>
        </div>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={refreshPolicies}>刷新</Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新建策略</Button>
        </Space>
      </div>

      <Row gutter={16}>
        <Col xs={24} md={10} lg={9}>
          <Card
            title={
              <Space>
                <AppstoreOutlined style={{ color: '#55a722' }} />
                <span>策略列表</span>
                <Text type="secondary" style={{ fontSize: 12 }}>{policies.length} 个</Text>
              </Space>
            }
            size="small"
            loading={loading}
            bodyStyle={{ padding: 8 }}
          >
            {policies.length === 0 ? (
              <div style={{ padding: 32, textAlign: 'center' }}>
                <Empty description="还没有策略" />
              </div>
            ) : (
              <>
                <Input.Search
                  placeholder="搜索策略名称 / ID"
                  allowClear
                  value={policyKeyword}
                  onChange={e => { setPolicyKeyword(e.target.value); setPolicyPage(1) }}
                  style={{ marginBottom: 8 }}
                />
                <Space direction="vertical" size={8} style={{ width: '100%' }}>
                  {pagedPolicies.length === 0 && (
                    <div style={{ padding: 24, textAlign: 'center' }}>
                      <Empty description="没有匹配的策略" image={Empty.PRESENTED_IMAGE_SIMPLE} />
                    </div>
                  )}
                  {pagedPolicies.map(p => {
                    const active = selectedId === p.policy_id
                    const overrideCount = Object.keys(p.rule_overrides || {}).length
                    return (
                      <div
                        key={p.policy_id}
                        onClick={() => setSelectedId(p.policy_id)}
                        style={{
                          padding: 12,
                          borderRadius: 6,
                        cursor: 'pointer',
                        background: active ? 'rgba(85, 167, 34, 0.08)' : 'rgba(255, 255, 255, 0.03)',
                        border: active ? '1px solid #55a722' : '1px solid #30363d',
                        boxShadow: active ? '0 2px 8px rgba(85, 167, 34, 0.2)' : 'none',
                        transition: 'all 0.2s',
                      }}
                    >
                      {/* 头部：名称 + 模式徽章 */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                        <Text strong style={{ fontSize: 14 }}>{p.name}</Text>
                        <Tag
                          color={p.default_mode === 'enforce' ? 'red' : 'blue'}
                          style={{ margin: 0, fontWeight: 500 }}
                        >
                          {p.default_mode === 'enforce' ? '监控+阻断' : '仅监控'}
                        </Tag>
                      </div>

                      {/* 徽章行 */}
                      {(p.is_builtin || !p.enabled) && (
                        <div style={{ marginBottom: 8 }}>
                          {p.is_builtin && <Tag color="geekblue" style={{ margin: 0, marginRight: 4 }}>内置</Tag>}
                          {!p.enabled && <Tag style={{ margin: 0 }}>已停用</Tag>}
                        </div>
                      )}

                      {/* Policy ID */}
                      <div style={{ marginBottom: 8, fontSize: 11 }}>
                        <Text type="secondary">ID: </Text>
                        <Text code style={{ fontSize: 11 }}>{p.policy_id}</Text>
                      </div>

                      {/* 核心指标 */}
                      <div style={{ marginBottom: 10, display: 'flex', gap: 16, fontSize: 12 }}>
                        <span>
                          <Text type="secondary">规则 </Text>
                          <Text strong>{p.rule_count}</Text>
                        </span>
                        <span>
                          <Text type="secondary">绑定 </Text>
                          <Text strong>{p.bindings_count}</Text>
                        </span>
                        <span>
                          <Text type="secondary">心跳 </Text>
                          <Text strong>{p.heartbeat_interval}s</Text>
                        </span>
                        {overrideCount > 0 && (
                          <span>
                            <Text type="secondary">覆盖 </Text>
                            <Text strong style={{ color: '#fa8c16' }}>{overrideCount}</Text>
                          </span>
                        )}
                      </div>

                      {/* 操作 */}
                      <Space size={4}>
                        <Button
                          size="small"
                          icon={<EditOutlined />}
                          onClick={e => { e.stopPropagation(); openEdit(p) }}
                        >编辑</Button>
                        <Popconfirm
                          title="确定删除该策略？"
                          description={
                            p.is_builtin
                              ? `这是内置策略，删除后需要重新创建（或重新 migrate 会自动重建）。绑定了 ${p.bindings_count} 个目标，删除后自动解绑。`
                              : `绑定了 ${p.bindings_count} 个目标，删除后自动解绑`
                          }
                          onConfirm={e => { e?.stopPropagation?.(); handleDeletePolicy(p) }}
                          okButtonProps={{ danger: true }}
                          okText="删除"
                          cancelText="取消"
                        >
                          <Button
                            size="small"
                            danger
                            icon={<DeleteOutlined />}
                            onClick={e => e.stopPropagation()}
                          >删除</Button>
                        </Popconfirm>
                      </Space>
                    </div>
                  )
                })}
                </Space>
                {policyTotal > POLICY_PAGE_SIZE && (
                  <div style={{ marginTop: 12, textAlign: 'center' }}>
                    <Pagination
                      current={policyPage}
                      total={policyTotal}
                      pageSize={POLICY_PAGE_SIZE}
                      onChange={setPolicyPage}
                      size="small"
                      showSizeChanger={false}
                      showTotal={(t, [from, to]) => `${from}-${to} / 共 ${t}`}
                    />
                  </div>
                )}
              </>
            )}
          </Card>
        </Col>

        <Col xs={24} md={14} lg={15}>
          <Card
            title={
              <Space>
                <SafetyCertificateOutlined />
                <span>策略详情</span>
                {selectedPolicy && <Text type="secondary" style={{ fontSize: 13 }}>· {selectedPolicy.name}</Text>}
              </Space>
            }
            size="small"
            loading={detailLoading}
            extra={
              detail && (
                <Space>
                  <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(detail)}>编辑</Button>
                  <Button size="small" type="primary" icon={<ThunderboltOutlined />} onClick={openBindingsEditor}>
                    下发到机器
                  </Button>
                </Space>
              )
            }
          >
            {!detail ? (
              <Empty description="从左侧选择一个策略" />
            ) : (
              <Space direction="vertical" style={{ width: '100%' }} size={16}>
                {/* ===== 基本信息区 ===== */}
                <div>
                  <div style={{ marginBottom: 12 }}>
                    <Space size={8} wrap>
                      <Title level={4} style={{ margin: 0 }}>{detail.name}</Title>
                      {detail.is_builtin && <Tag color="geekblue">内置</Tag>}
                      {detail.enabled ? <Tag color="success">已启用</Tag> : <Tag>已停用</Tag>}
                      <Tag color={detail.default_mode === 'enforce' ? 'red' : 'blue'}>
                        {detail.default_mode === 'enforce' ? '监控+阻断' : '仅监控'}
                      </Tag>
                    </Space>
                  </div>
                  {detail.description && (
                    <Paragraph type="secondary" style={{ marginBottom: 12, fontSize: 13 }}>
                      {detail.description}
                    </Paragraph>
                  )}
                  <div style={{
                    background: 'rgba(255, 255, 255, 0.04)',
                    padding: 12,
                    borderRadius: 6,
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))',
                    gap: 12,
                  }}>
                    <PolicyStat label="Policy ID" value={<Text code style={{ fontSize: 12 }}>{detail.policy_id}</Text>} />
                    <PolicyStat label="规则数" value={<Text strong style={{ fontSize: 16 }}>{detail.rule_count}</Text>} />
                    <PolicyStat label="心跳间隔" value={<Text strong>{detail.heartbeat_interval}s</Text>} />
                    <PolicyStat label="阻断级别" value={
                      detail.default_mode === 'enforce'
                        ? <Space size={2}>{detail.block_severity.map(s => <Tag key={s} color={severityColor[s]} style={{ margin: 0, fontSize: 11 }}>{severityText[s]}</Tag>)}</Space>
                        : <Text type="secondary" style={{ fontSize: 12 }}>仅监控不生效</Text>
                    } />
                    <PolicyStat label="规则覆盖" value={
                      Object.keys(detail.rule_overrides || {}).length > 0
                        ? <Text strong style={{ color: '#d48806' }}>{Object.keys(detail.rule_overrides).length} 条</Text>
                        : <Text type="secondary">无</Text>
                    } />
                    <PolicyStat label="更新时间" value={
                      <Text style={{ fontSize: 12 }}>{detail.updated_at ? dayjs(detail.updated_at).format('MM/DD HH:mm') : '-'}</Text>
                    } />
                  </div>
                </div>

                {/* ===== 绑定目标 ===== */}
                <Card
                  size="small"
                  type="inner"
                  title={<Space><ThunderboltOutlined /><span>绑定目标</span><Tag style={{ margin: 0 }}>{detail.bindings.length}</Tag></Space>}
                >
                  {detail.bindings.length === 0 ? (
                    <div style={{ padding: 16, textAlign: 'center' }}>
                      <Text type="secondary">暂无绑定。点击右上角"下发到机器"开始配置。</Text>
                    </div>
                  ) : (
                    <Space direction="vertical" size={6} style={{ width: '100%' }}>
                      {detail.bindings.map(b => (
                        <div
                          key={b.id}
                          style={{
                            padding: '6px 10px',
                            background: 'rgba(255, 255, 255, 0.04)',
                            borderRadius: 4,
                            display: 'flex',
                            alignItems: 'center',
                            gap: 8,
                          }}
                        >
                          {b.target_type === 'all' && (
                            <><Tag color="gold" style={{ margin: 0 }}>所有机器</Tag><Text type="secondary" style={{ fontSize: 12 }}>覆盖全部接入机器</Text></>
                          )}
                          {b.target_type === 'machine' && (
                            <><Tag color="blue" style={{ margin: 0 }}>指定机器</Tag><Text code style={{ fontSize: 12 }}>{b.target_value}</Text></>
                          )}
                          {b.target_type === 'group' && String(b.target_value || '').startsWith('label:') && (
                            <><Tag color="purple" style={{ margin: 0 }}>标签选择器</Tag><Text code style={{ fontSize: 12 }}>{String(b.target_value).replace(/^label:/, '')}</Text></>
                          )}
                          {b.target_type === 'group' && !String(b.target_value || '').startsWith('label:') && (
                            <><Tag color="cyan" style={{ margin: 0 }}>集群命名空间</Tag><Text code style={{ fontSize: 12 }}>{b.target_value}</Text></>
                          )}
                        </div>
                      ))}
                    </Space>
                  )}
                </Card>

                {/* ===== 规则列表 ===== */}
                <Card
                  size="small"
                  type="inner"
                  title={<Space><SafetyCertificateOutlined /><span>规则列表</span><Tag style={{ margin: 0 }}>{detail.rule_ids.length}</Tag></Space>}
                >
                  {detail.rule_ids.length === 0 ? (
                    <div style={{ padding: 16, textAlign: 'center' }}>
                      <Text type="secondary">该策略不包含任何规则</Text>
                    </div>
                  ) : (
                    <PolicyRulesView
                      ruleIds={detail.rule_ids}
                      rules={rules}
                      overrides={detail.rule_overrides || {}}
                    />
                  )}
                </Card>
              </Space>
            )}
          </Card>
        </Col>
      </Row>

      {/* ============ 策略编辑 Modal ============ */}
      <Modal
        title={editorMode === 'create' ? '新建策略' : '编辑策略'}
        open={editorOpen}
        onOk={submitEditor}
        onCancel={() => setEditorOpen(false)}
        confirmLoading={saving}
        okText="保存"
        width={800}
      >
        <Form form={form} layout="vertical">
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                label="Policy ID"
                name="policy_id"
                rules={[
                  { required: true, message: '必填' },
                  { pattern: /^[a-zA-Z0-9_.:-]+$/, message: '仅支持字母/数字/._-:' },
                  { max: 128 },
                ]}
              >
                <Input placeholder="web-strict / db-base / ..." disabled={editorMode === 'edit'} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="策略名称" name="name" rules={[{ required: true, max: 255 }]}>
                <Input placeholder="例：Web 服务器基线策略" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item label="描述" name="description">
            <Input.TextArea rows={2} maxLength={2000} />
          </Form.Item>

          <Form.Item label="默认运行模式" required>
            <Form.Item name="default_mode" noStyle rules={[{ required: true }]}>
              <Radio.Group>
                <Radio.Button value="monitor">
                  <Space size={4}>
                    <Tag color="blue" style={{ margin: 0 }}>监控</Tag>
                    <Text type="secondary" style={{ fontSize: 12 }}>命中只告警</Text>
                  </Space>
                </Radio.Button>
                <Radio.Button value="enforce">
                  <Space size={4}>
                    <Tag color="red" style={{ margin: 0 }}>监控+阻断</Tag>
                    <Text type="secondary" style={{ fontSize: 12 }}>命中按级别阻断</Text>
                  </Space>
                </Radio.Button>
              </Radio.Group>
            </Form.Item>
          </Form.Item>

          <Form.Item
            label={<Space>选择规则<Text type="secondary">点击节点勾选，共 {rules.filter(r => r.enabled && r.status === 'published').length} 条可选。勾选后可对单条规则设置"强制监控"或"强制阻断"来覆盖默认模式</Text></Space>}
          >
            <RuleSelectorWithOverrides
              treeNodes={ruleTreeNodes}
              rules={rules}
              form={form}
            />
          </Form.Item>
          <Form.Item name="rule_ids" hidden><Input /></Form.Item>
          <Form.Item name="rule_overrides" hidden><Input /></Form.Item>

          <Row gutter={16}>
            <Col span={8}>
              <Form.Item label="阻断级别（enforce 时生效）" name="block_severity" rules={[{ required: true, type: 'array', min: 1 }]}>
                <Select mode="multiple" placeholder="选择需要阻断的级别" maxTagCount="responsive">
                  {(['critical', 'high', 'medium', 'low'] as Severity[]).map(s => (
                    <Select.Option key={s} value={s}>{severityText[s]}</Select.Option>
                  ))}
                </Select>
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item label="心跳间隔（秒）" name="heartbeat_interval" rules={[{ required: true }]}>
                <InputNumber min={5} max={3600} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item label="启用" name="enabled" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      {/* ============ 绑定管理 Modal ============ */}
      <Modal
        title={detail ? `下发 ${detail.name}` : '下发'}
        open={bindingsOpen}
        onOk={saveBindings}
        onCancel={() => setBindingsOpen(false)}
        confirmLoading={bindingsSaving}
        okText="保存"
        width={980}
      >
        {detail && (
          <BindingsEditor
            bindings={bindingsDraft}
            setBindings={setBindingsDraft}
            targets={targets}
            podList={podList}
          />
        )}
      </Modal>
    </div>
  )
}

/* ================== 规则选择 + override 下拉 ================== */

/**
 * 规则选择器（基于 Form.useWatch）：
 *   - 勾选 rule_ids（字段 name="rule_ids"）
 *   - 对已勾选的规则右侧出现 override 下拉
 *   - override 值写回 form 字段 name="rule_overrides"
 * 不直接接收 value/onChange（因为它同时操作两个字段）。
 */
function RuleSelectorWithOverrides({
  treeNodes, form,
}: {
  treeNodes: DataNode[]
  rules?: GuardRule[]
  form: any
}) {
  const ruleIds: string[] = Form.useWatch('rule_ids', form) || []
  const ruleOverrides: Record<string, PolicyMode> = Form.useWatch('rule_overrides', form) || {}

  const setRuleIds = (next: string[]) => {
    form.setFieldValue('rule_ids', next)
    // 同时清理掉不在列表里的 override
    const nextOverrides: Record<string, PolicyMode> = {}
    for (const [rid, mode] of Object.entries(ruleOverrides)) {
      if (next.includes(rid)) nextOverrides[rid] = mode
    }
    form.setFieldValue('rule_overrides', nextOverrides)
  }

  const setRuleOverride = (ruleId: string, mode: PolicyMode | undefined) => {
    const next = { ...ruleOverrides }
    if (mode) next[ruleId] = mode
    else delete next[ruleId]
    form.setFieldValue('rule_overrides', next)
  }

  // 为 treeNodes 的 leaf 节点注入"override 下拉"
  const enrichedNodes: DataNode[] = treeNodes.map(node => ({
    ...node,
    children: (node.children || []).map((leaf: any) => {
      const ruleId = leaf.key as string
      const selected = ruleIds.includes(ruleId)
      const override = ruleOverrides[ruleId]
      return {
        ...leaf,
        title: (
          <Space size={4}>
            {leaf.title}
            {selected && (
              <Select
                size="small"
                style={{ width: 120 }}
                placeholder="跟随策略"
                allowClear
                value={override}
                onChange={(val: PolicyMode | undefined) => setRuleOverride(ruleId, val)}
                onClick={e => e.stopPropagation()}
                options={[
                  { value: 'monitor', label: '强制监控' },
                  { value: 'enforce', label: '强制阻断' },
                ]}
              />
            )}
          </Space>
        ),
      }
    }),
  }))

  return (
    <div style={{ maxHeight: 400, overflow: 'auto', border: '1px solid #e8e8e8', padding: 8, borderRadius: 4 }}>
      <Tree
        checkable
        selectable={false}
        defaultExpandAll={false}
        checkedKeys={ruleIds}
        onCheck={(checked) => {
          const keys = Array.isArray(checked) ? checked : checked.checked
          setRuleIds((keys as string[]).filter(k => !String(k).startsWith('cat:')))
        }}
        treeData={enrichedNodes}
      />
    </div>
  )
}

/* ================== 绑定编辑器 ================== */

function BindingsEditor({
  bindings, setBindings, targets, podList,
}: {
  bindings: Array<{ target_type: BindingTarget; target_value?: string | null }>
  setBindings: (b: Array<{ target_type: BindingTarget; target_value?: string | null }>) => void
  targets: GuardTargets
  podList: MachineInfo[]
}) {
  const hasAll = bindings.some(b => b.target_type === 'all')
  const machineValues = bindings.filter(b => b.target_type === 'machine').map(b => b.target_value || '')
  // 按 target_value 前缀分两类：label: 开头是标签选择器，其他是 cluster/ns 组
  const groupBindings = bindings.filter(b => b.target_type === 'group')
  const nsGroupValues = groupBindings.filter(b => !String(b.target_value || '').startsWith('label:')).map(b => b.target_value || '')
  const labelSelectors = groupBindings.filter(b => String(b.target_value || '').startsWith('label:')).map(b => String(b.target_value).replace(/^label:/, ''))

  // 预览命中机器数
  const [selectorInput, setSelectorInput] = useState('')
  const [previewResult, setPreviewResult] = useState<SelectorPreviewResult | null>(null)
  const [previewing, setPreviewing] = useState(false)

  const runPreview = async (sel: string) => {
    const s = sel.trim()
    if (!s) { setPreviewResult(null); return }
    setPreviewing(true)
    try {
      const result = await previewLabelSelector(`label:${s}`)
      setPreviewResult(result)
    } catch (err: any) {
      message.error('预览失败：' + (err?.response?.data?.error || err?.message || ''))
      setPreviewResult(null)
    } finally {
      setPreviewing(false)
    }
  }

  const toggleAll = (checked: boolean) => {
    if (checked) {
      setBindings([{ target_type: 'all', target_value: null }])
    } else {
      setBindings(bindings.filter(b => b.target_type !== 'all'))
    }
  }

  const setMachineValues = (vals: string[]) => {
    const rest = bindings.filter(b => b.target_type !== 'machine')
    setBindings([...rest, ...vals.map(v => ({ target_type: 'machine' as BindingTarget, target_value: v }))])
  }

  const setNsGroupValues = (vals: string[]) => {
    const rest = bindings.filter(b => !(b.target_type === 'group' && !String(b.target_value || '').startsWith('label:')))
    setBindings([...rest, ...vals.map(v => ({ target_type: 'group' as BindingTarget, target_value: v }))])
  }

  const addLabelSelector = () => {
    const s = selectorInput.trim()
    if (!s) return
    if (labelSelectors.includes(s)) {
      message.warning('已添加该选择器')
      return
    }
    setBindings([...bindings, { target_type: 'group', target_value: `label:${s}` }])
    setSelectorInput('')
    setPreviewResult(null)
  }

  const removeLabelSelector = (selector: string) => {
    setBindings(bindings.filter(b => !(b.target_type === 'group' && b.target_value === `label:${selector}`)))
  }

  return (
    <Space direction="vertical" style={{ width: '100%' }} size="middle">
      <Alert
        type="info"
        showIcon
        message="选择要下发该策略的机器"
        description='可以同时选择：全体机器（建议配合"内置策略"使用）、指定机器（精确到 agent_id）、指定机器组（按集群/命名空间）。同一台机器绑定多个策略时，规则取并集。'
      />

      <Card size="small">
        <Space>
          <Switch checked={hasAll} onChange={toggleAll} />
          <Text strong>所有机器</Text>
          <Text type="secondary">（勾选后会忽略下面的具体选择）</Text>
        </Space>
      </Card>

      <Card size="small" title="指定机器" extra={<Tag color="blue">{machineValues.length} 台</Tag>}>
        <MachineSelector
          machines={podList}
          value={machineValues}
          onChange={setMachineValues}
          disabled={hasAll}
          emptyText={hasAll ? '已选"所有机器"' : '没有匹配的机器'}
          pageSize={8}
          height={280}
        />
      </Card>

      <Card size="small" title="集群命名空间组" extra={<Tag color="cyan">{nsGroupValues.length} 组</Tag>}>
        <Select
          mode="multiple"
          placeholder={hasAll ? '已选"所有机器"' : '选择 cluster/namespace'}
          style={{ width: '100%' }}
          value={nsGroupValues}
          onChange={setNsGroupValues}
          disabled={hasAll}
          options={(targets.groups || []).map(g => ({
            value: g.key,
            label: g.key,
          }))}
        />
      </Card>

      <Card size="small" title={<Space>标签选择器<Text type="secondary">· 动态匹配</Text></Space>} extra={<Tag color="purple">{labelSelectors.length} 条</Tag>}>
        <Space direction="vertical" style={{ width: '100%' }} size={8}>
          <Alert
            type="info"
            style={{ marginBottom: 4 }}
            message={<Text style={{ fontSize: 12 }}>
              语法示例：<Text code>role=web</Text> · <Text code>env in (prod,staging)</Text> · <Text code>env!=dev</Text> · <Text code>has:role</Text> · <Text code>role=web;tier=frontend</Text>（多条件用 ; 分隔 AND）
            </Text>}
          />
          {labelSelectors.length > 0 && (
            <Space direction="vertical" style={{ width: '100%' }} size={4}>
              {labelSelectors.map(s => (
                <Space key={s}>
                  <Tag color="purple" style={{ padding: '2px 8px' }}>{s}</Tag>
                  <Button size="small" type="link" danger onClick={() => removeLabelSelector(s)}>删除</Button>
                </Space>
              ))}
            </Space>
          )}
          <Space.Compact style={{ width: '100%' }}>
            <Input
              disabled={hasAll}
              placeholder="输入选择器，如：role=web"
              value={selectorInput}
              onChange={e => setSelectorInput(e.target.value)}
              onBlur={() => runPreview(selectorInput)}
              onPressEnter={() => runPreview(selectorInput)}
            />
            <Button loading={previewing} disabled={hasAll || !selectorInput.trim()} onClick={() => runPreview(selectorInput)}>预览</Button>
            <Button type="primary" disabled={hasAll || !selectorInput.trim()} onClick={addLabelSelector}>添加</Button>
          </Space.Compact>
          {previewResult && previewResult.total === 0 && (
            <Alert
              type="warning"
              showIcon
              message="未命中任何机器"
              description="检查选择器语法，或先在机器管理页给机器打上对应标签。"
            />
          )}
          {previewResult && previewResult.total > 0 && (
            <div style={{
              border: '1px solid #30363d',
              borderRadius: 6,
              background: 'rgba(85, 167, 34, 0.04)',
              padding: 8,
            }}>
              <div style={{ marginBottom: 6, fontSize: 12 }}>
                <Text type="secondary">命中 </Text>
                <Text strong style={{ color: '#55a722' }}>{previewResult.total}</Text>
                <Text type="secondary"> 台机器</Text>
              </div>
              <Table
                size="small"
                rowKey="pod_id"
                dataSource={previewResult.matched}
                pagination={previewResult.matched.length > 8 ? { pageSize: 8, size: 'small' } : false}
                scroll={{ y: 240 }}
                columns={[
                  {
                    title: '机器',
                    key: 'machine',
                    render: (_, m) => (
                      <Space direction="vertical" size={0}>
                        <Text style={{ fontSize: 12 }}>{m.display_name || m.pod_id}</Text>
                        <Text type="secondary" code style={{ fontSize: 10 }}>{m.agent_id || m.pod_id}</Text>
                      </Space>
                    ),
                  },
                  {
                    title: '集群/命名空间',
                    key: 'ns',
                    width: 140,
                    render: (_, m) => <Text style={{ fontSize: 11 }}>{m.cluster_name}/{m.namespace}</Text>,
                  },
                  {
                    title: '标签',
                    key: 'labels',
                    render: (_, m) => {
                      const entries = Object.entries(m.labels || {})
                        .filter(([k]) => !['cluster', 'env', 'hostname', 'os'].includes(k))
                      return (
                        <Space size={2} wrap>
                          {entries.map(([k, v]) => (
                            <Tag key={k} color="geekblue" style={{ margin: 0, fontSize: 10 }}>{k}={v}</Tag>
                          ))}
                        </Space>
                      )
                    },
                  },
                ]}
              />
            </div>
          )}
        </Space>
      </Card>
    </Space>
  )
}

export default Policies
