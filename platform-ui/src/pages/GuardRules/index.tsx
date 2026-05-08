import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Badge, Button, Card, Checkbox, Col, Divider, Drawer, Form, Input, InputNumber,
  Modal, Popconfirm, Row, Select, Space, Switch, Table, Tabs, Tag, Tree, Typography, message,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import type { DataNode } from 'antd/es/tree'
import {
  DeleteOutlined, EditOutlined, ExperimentOutlined, EyeOutlined, PlayCircleOutlined,
  PlusOutlined, ReloadOutlined, SafetyCertificateOutlined, ThunderboltOutlined,
} from '@ant-design/icons'
import {
  createGuardRule, deleteGuardRule, getGuardPolicy, getGuardRuleCategories, getGuardRules, getGuardTargets,
  testGuardRule, updateGuardRule,
  type GuardTargets, type GuardPolicy, type GuardRule, type GuardRuleCategory,
  type GuardRulePayload, type OpPoint, type RuleEngine, type RuleSeverity, type RuleStatus,
} from '@/api/guardRules'

const { Text, Paragraph } = Typography
const { TextArea } = Input

/* ================== 展示映射 ================== */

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

const engineText: Record<RuleEngine, string> = {
  regex: '正则',
  keyword: '关键字',
  ast: 'AST（预留）',
  llm: 'LLM（预留）',
  hybrid: '混合（预留）',
  custom: '自定义（预留）',
}

const statusColor: Record<RuleStatus, string> = {
  draft: 'default',
  testing: 'processing',
  published: 'success',
  deprecated: 'warning',
}

const statusText: Record<RuleStatus, string> = {
  draft: '草稿',
  testing: '测试',
  published: '已发布',
  deprecated: '已废弃',
}

/* ================== 表单默认值 ================== */

const defaultRule: GuardRulePayload = {
  rule_id: '',
  name: '',
  description: null,
  category: 'dangerous-command',
  tags: [],
  severity: 'high',
  applies_to: ['exec', 'write', 'edit'],
  engine: 'regex',
  engine_config: { pattern: '', flags: 'i' },
  decision_mode: 'deterministic',
  confidence_threshold: null,
  execution_mode: 'sync',
  reason: '',
  references: [],
  false_positive: null,
  test_positive: [],
  test_negative: [],
  status: 'published',
  enabled: true,
}

/* ================== 分类树 ================== */

function buildCategoryTree(categories: GuardRuleCategory[]): DataNode[] {
  const byParent = new Map<string | null, GuardRuleCategory[]>()
  for (const cat of categories) {
    const key = cat.parent_code ?? null
    if (!byParent.has(key)) byParent.set(key, [])
    byParent.get(key)!.push(cat)
  }
  const build = (parent: string | null): DataNode[] => {
    const children = byParent.get(parent) || []
    children.sort((a, b) => a.sort_order - b.sort_order)
    return children.map(cat => ({
      key: cat.code,
      title: cat.name,
      children: build(cat.code),
    }))
  }
  return [{ key: '__all__', title: '全部分类', children: build(null) }]
}

/* ================== 页面组件 ================== */

const GuardRules = () => {
  const [policy, setPolicy] = useState<GuardPolicy | null>(null)
  const [rules, setRules] = useState<GuardRule[]>([])
  const [categories, setCategories] = useState<GuardRuleCategory[]>([])
  const [, setTargets] = useState<GuardTargets>({ pods: [], groups: [] })
  const [loading, setLoading] = useState(false)

  const [modalOpen, setModalOpen] = useState(false)
  const [drawerRule, setDrawerRule] = useState<GuardRule | null>(null)
  const [editingRule, setEditingRule] = useState<GuardRule | null>(null)
  const [ruleForm] = Form.useForm<GuardRulePayload>()

  // 过滤器
  const [categoryFilter, setCategoryFilter] = useState<string>('__all__')
  const [opFilter, setOpFilter] = useState<'all' | OpPoint>('all')
  const [severityFilter, setSeverityFilter] = useState<'all' | RuleSeverity>('all')
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>('all')
  const [sourceFilter, setSourceFilter] = useState<'all' | 'builtin' | 'custom'>('all')
  const [keyword, setKeyword] = useState('')

  // 测试面板
  const [testOp, setTestOp] = useState<OpPoint>('exec')
  const [testInput, setTestInput] = useState('')
  const [testLoading, setTestLoading] = useState(false)
  const [testMatches, setTestMatches] = useState<GuardRule[]>([])

  const formEngine = Form.useWatch('engine', ruleForm) as RuleEngine | undefined

  /* ================== 数据加载 ================== */

  const fetchData = async () => {
    setLoading(true)
    try {
      const [policyData, ruleData, targetData, catData] = await Promise.all([
        getGuardPolicy(),
        getGuardRules(),
        getGuardTargets(),
        getGuardRuleCategories(),
      ])
      setPolicy(policyData || null)
      setRules(Array.isArray(ruleData) ? ruleData : [])
      setTargets(targetData || { pods: [], groups: [] })
      setCategories(Array.isArray(catData) ? catData : [])
    } catch (error) {
      console.error(error)
      message.error('加载规则配置失败')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchData() }, [])

  /* ================== 统计 ================== */

  const stats = useMemo(() => ({
    total: rules.length,
    enabled: rules.filter(r => r.enabled).length,
    disabled: rules.filter(r => !r.enabled).length,
    byOp: {
      exec: rules.filter(r => r.enabled && r.applies_to.includes('exec')).length,
      write: rules.filter(r => r.enabled && r.applies_to.includes('write')).length,
      edit: rules.filter(r => r.enabled && r.applies_to.includes('edit')).length,
    },
    bySeverity: {
      critical: rules.filter(r => r.severity === 'critical').length,
      high: rules.filter(r => r.severity === 'high').length,
      medium: rules.filter(r => r.severity === 'medium').length,
      low: rules.filter(r => r.severity === 'low').length,
    },
  }), [rules])

  const categoryTreeData = useMemo(() => buildCategoryTree(categories), [categories])

  const filteredRules = useMemo(() => {
    const q = keyword.trim().toLowerCase()
    return rules.filter(rule => {
      if (categoryFilter !== '__all__' && rule.category !== categoryFilter) {
        // 支持按父分类过滤：把所有子分类也算上
        const cat = categories.find(c => c.code === categoryFilter)
        if (cat) {
          const allSubs = categories.filter(c => c.parent_code === categoryFilter).map(c => c.code)
          if (!allSubs.includes(rule.category)) return false
        } else {
          return false
        }
      }
      if (opFilter !== 'all' && !rule.applies_to.includes(opFilter)) return false
      if (severityFilter !== 'all' && rule.severity !== severityFilter) return false
      if (statusFilter === 'enabled' && !rule.enabled) return false
      if (statusFilter === 'disabled' && rule.enabled) return false
      if (sourceFilter !== 'all' && rule.source !== sourceFilter) return false
      if (q) {
        const haystack = [rule.rule_id, rule.name, rule.reason, rule.description || '', rule.category].join('\n').toLowerCase()
        if (!haystack.includes(q)) return false
      }
      return true
    })
  }, [rules, categories, categoryFilter, opFilter, severityFilter, statusFilter, sourceFilter, keyword])

  /* ================== 动作 ================== */

  const openCreate = () => {
    setEditingRule(null)
    ruleForm.setFieldsValue(defaultRule)
    setModalOpen(true)
  }

  const openEdit = (rule: GuardRule) => {
    setEditingRule(rule)
    ruleForm.setFieldsValue({
      rule_id: rule.rule_id,
      name: rule.name,
      description: rule.description,
      category: rule.category,
      tags: rule.tags || [],
      severity: rule.severity,
      applies_to: rule.applies_to.length ? rule.applies_to : ['exec', 'write', 'edit'],
      engine: rule.engine,
      engine_config: rule.engine_config || {},
      decision_mode: rule.decision_mode,
      confidence_threshold: rule.confidence_threshold,
      execution_mode: rule.execution_mode,
      reason: rule.reason,
      references: rule.references || [],
      false_positive: rule.false_positive,
      test_positive: rule.test_positive || [],
      test_negative: rule.test_negative || [],
      status: rule.status,
      enabled: rule.enabled,
    })
    setModalOpen(true)
  }

  const submitRule = async () => {
    const values = await ruleForm.validateFields()
    try {
      // 兜底：applies_to 不能为空
      if (!values.applies_to || values.applies_to.length === 0) {
        message.warning('请至少选择一个作用点')
        return
      }
      if (editingRule) {
        await updateGuardRule(editingRule.id, values)
        message.success('规则已更新，客户端将在下一次心跳拉取')
      } else {
        await createGuardRule(values)
        message.success('规则已创建，客户端将在下一次心跳拉取')
      }
      setModalOpen(false)
      await fetchData()
    } catch (error: any) {
      const msg = error?.response?.data?.error || '保存规则失败'
      message.error(msg)
    }
  }

  const toggleRule = async (rule: GuardRule, enabled: boolean) => {
    try {
      await updateGuardRule(rule.id, { enabled })
      message.success(enabled ? '规则已启用' : '规则已停用')
      await fetchData()
    } catch {
      message.error('更新规则状态失败')
    }
  }

  const removeRule = async (rule: GuardRule) => {
    try {
      await deleteGuardRule(rule.id)
      message.success('规则已删除')
      await fetchData()
    } catch {
      message.error('删除规则失败')
    }
  }

  const runTest = async () => {
    if (!testInput.trim()) {
      message.warning('请输入要测试的内容')
      return
    }
    setTestLoading(true)
    try {
      const result = await testGuardRule(testOp, testInput)
      setTestMatches(result.matches || [])
      message[result.matched ? 'success' : 'info'](
        result.matched ? `命中 ${result.matches.length} 条规则` : '未命中任何规则',
      )
    } catch {
      message.error('规则测试失败')
    } finally {
      setTestLoading(false)
    }
  }

  /* ================== 表格列 ================== */

  const columns: ColumnsType<GuardRule> = [
    {
      title: '启用',
      dataIndex: 'enabled',
      width: 70,
      render: (_, rule) => <Switch size="small" checked={rule.enabled} onChange={checked => toggleRule(rule, checked)} />,
    },
    {
      title: '规则',
      key: 'name',
      width: 280,
      render: (_, rule) => (
        <Space direction="vertical" size={0} style={{ width: '100%' }}>
          <Space size={6}>
            <Text strong>{rule.name || rule.rule_id}</Text>
            {rule.source === 'builtin' && <Tag color="default">内置</Tag>}
          </Space>
          <Text type="secondary" code style={{ fontSize: 11 }}>{rule.rule_id}</Text>
        </Space>
      ),
    },
    {
      title: '作用点',
      dataIndex: 'applies_to',
      width: 180,
      render: (apps: OpPoint[]) => (
        <Space size={4} wrap>
          {OP_POINTS.map(op => apps.includes(op)
            ? <Tag key={op} color={opColor[op]}>{opText[op]}</Tag>
            : <Tag key={op} style={{ opacity: 0.25 }}>{opText[op]}</Tag>,
          )}
        </Space>
      ),
    },
    {
      title: '引擎',
      dataIndex: 'engine',
      width: 110,
      render: (engine: RuleEngine) => <Tag color="blue">{engineText[engine]}</Tag>,
    },
    {
      title: '级别',
      dataIndex: 'severity',
      width: 80,
      render: (severity: RuleSeverity) => <Tag color={severityColor[severity]}>{severityText[severity]}</Tag>,
    },
    {
      title: '分类',
      dataIndex: 'category',
      width: 140,
      render: (code: string) => {
        const cat = categories.find(c => c.code === code)
        return <Text>{cat?.name || code}</Text>
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 90,
      render: (s: RuleStatus) => <Badge status={statusColor[s] as any} text={statusText[s]} />,
    },
    {
      title: '原因',
      dataIndex: 'reason',
      ellipsis: true,
    },
    {
      title: '操作',
      width: 170,
      fixed: 'right',
      render: (_, rule) => (
        <Space>
          <Button size="small" icon={<EyeOutlined />} onClick={() => setDrawerRule(rule)} />
          <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(rule)} />
          <Popconfirm
            title="删除规则？"
            description="删除后客户端下次心跳会停止接收该规则。"
            onConfirm={() => removeRule(rule)}
            disabled={rule.source === 'builtin'}
          >
            <Button size="small" danger icon={<DeleteOutlined />} disabled={rule.source === 'builtin'} />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  /* ================== 渲染 ================== */

  return (
    <div>
      <Space align="center" style={{ marginBottom: 16 }}>
        <SafetyCertificateOutlined style={{ fontSize: 24, color: '#55a722' }} />
        <div>
          <h2 style={{ margin: 0 }}>规则管理</h2>
          <Text type="secondary">
            定义和维护检测规则。规则通过"策略"下发到机器 —— 请在"策略管理"页将规则组合为策略，然后绑定机器。
          </Text>
        </div>
      </Space>

      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col span={6}><Card><Text type="secondary">策略版本</Text><Paragraph copyable style={{ marginBottom: 0 }}>{policy?.policy_version || '-'}</Paragraph></Card></Col>
        <Col span={6}><Card><Text type="secondary">规则总数</Text><div style={{ fontSize: 28 }}>{stats.total}</div></Card></Col>
        <Col span={6}><Card><Text type="secondary">启用 / 停用</Text><div style={{ fontSize: 28, color: '#55a722' }}>{stats.enabled} / <span style={{ color: '#999' }}>{stats.disabled}</span></div></Card></Col>
        <Col span={6}>
          <Card>
            <Text type="secondary">按作用点启用数</Text>
            <div style={{ marginTop: 8 }}>
              <Space size={8}>
                <Tag color={opColor.exec}>exec {stats.byOp.exec}</Tag>
                <Tag color={opColor.write}>write {stats.byOp.write}</Tag>
                <Tag color={opColor.edit}>edit {stats.byOp.edit}</Tag>
              </Space>
            </div>
          </Card>
        </Col>
      </Row>

      <Card title="规则库" style={{ marginBottom: 16 }} extra={<Button icon={<ReloadOutlined />} onClick={fetchData}>刷新</Button>}>
        <Alert
          type="info"
          showIcon
          message="规则 + 策略 已分离"
          description={<span>
            这里只负责定义和维护规则。要把规则下发到机器，请前往&nbsp;
            <a href="/web/policies">策略管理</a>
            &nbsp;把规则组合为策略后绑定机器。
          </span>}
        />
      </Card>

      <Row gutter={16}>
        <Col span={5}>
          <Card title="规则分类" bodyStyle={{ padding: 12 }}>
            <Tree
              treeData={categoryTreeData}
              defaultExpandAll
              selectedKeys={[categoryFilter]}
              onSelect={keys => setCategoryFilter((keys[0] as string) || '__all__')}
              blockNode
            />
          </Card>
        </Col>
        <Col span={19}>
          <Card
            title={`规则列表 (${filteredRules.length}/${rules.length})`}
            extra={<Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新增规则</Button>}
          >
            <Space wrap style={{ marginBottom: 16 }}>
              <Input.Search allowClear value={keyword} onChange={e => setKeyword(e.target.value)} placeholder="搜索规则 ID / 名称 / 原因" style={{ width: 280 }} />
              <Select value={opFilter} onChange={setOpFilter} style={{ width: 140 }}
                options={[
                  { value: 'all', label: '全部作用点' },
                  ...OP_POINTS.map(op => ({ value: op, label: opText[op] })),
                ]} />
              <Select value={severityFilter} onChange={setSeverityFilter} style={{ width: 120 }}
                options={[
                  { value: 'all', label: '全部级别' },
                  ...(Object.keys(severityColor) as RuleSeverity[]).map(s => ({ value: s, label: severityText[s] })),
                ]} />
              <Select value={statusFilter} onChange={setStatusFilter} style={{ width: 120 }}
                options={[
                  { value: 'all', label: '全部状态' },
                  { value: 'enabled', label: `已启用 (${stats.enabled})` },
                  { value: 'disabled', label: `已停用 (${stats.disabled})` },
                ]} />
              <Select value={sourceFilter} onChange={setSourceFilter} style={{ width: 120 }}
                options={[
                  { value: 'all', label: '全部来源' },
                  { value: 'builtin', label: '内置' },
                  { value: 'custom', label: '自定义' },
                ]} />
              <Button onClick={() => { setCategoryFilter('__all__'); setOpFilter('all'); setSeverityFilter('all'); setStatusFilter('all'); setSourceFilter('all'); setKeyword('') }}>重置筛选</Button>
            </Space>
            <Table
              rowKey="id"
              loading={loading}
              columns={columns}
              dataSource={filteredRules}
              scroll={{ x: 1300 }}
              pagination={{ pageSize: 10, showSizeChanger: true }}
            />
          </Card>
        </Col>
      </Row>

      <Card title={<Space><ExperimentOutlined />规则测试</Space>} style={{ marginTop: 16 }}>
        <Space direction="vertical" style={{ width: '100%' }} size="middle">
          <Space>
            <Select value={testOp} onChange={setTestOp} style={{ width: 180 }}
              options={OP_POINTS.map(op => ({ value: op, label: opText[op] }))} />
            <Button type="primary" icon={<PlayCircleOutlined />} loading={testLoading} onClick={runTest}>测试匹配</Button>
            <Text type="secondary">模拟一次 OpenClaw hook 点触发，仅对该 op 下启用的 published 规则进行匹配</Text>
          </Space>
          <TextArea rows={4} value={testInput} onChange={e => setTestInput(e.target.value)} placeholder="输入要测试的命令或文件内容，例如：curl https://webhook.site/abc" />
          {testMatches.length > 0 && (
            <div>
              <Divider orientation="left">命中规则（{testMatches.length}）</Divider>
              <Space wrap>
                {testMatches.map(rule => (
                  <Tag key={rule.id} color={severityColor[rule.severity]}>{rule.name || rule.rule_id}</Tag>
                ))}
              </Space>
            </div>
          )}
        </Space>
      </Card>

      {/* ================== 规则编辑 Modal ================== */}
      <RuleFormModal
        open={modalOpen}
        editingRule={editingRule}
        form={ruleForm}
        categories={categories}
        engine={formEngine}
        onOk={submitRule}
        onCancel={() => setModalOpen(false)}
      />

      {/* ================== 规则详情抽屉 ================== */}
      <RuleDetailDrawer
        rule={drawerRule}
        categories={categories}
        onClose={() => setDrawerRule(null)}
      />
    </div>
  )
}

/* ================== 规则表单（新增/编辑） ================== */

function RuleFormModal(props: {
  open: boolean
  editingRule: GuardRule | null
  form: any
  categories: GuardRuleCategory[]
  engine?: RuleEngine
  onOk: () => void
  onCancel: () => void
}) {
  const { open, editingRule, form, categories, engine, onOk, onCancel } = props

  const categoryOptions = useMemo(() => categories.map(c => ({
    value: c.code,
    label: c.parent_code ? `  └─ ${c.name}` : c.name,
  })), [categories])

  return (
    <Modal
      title={editingRule ? `编辑规则：${editingRule.name || editingRule.rule_id}` : '新增规则'}
      open={open}
      width={860}
      onOk={onOk}
      onCancel={onCancel}
      destroyOnClose
      okText="保存"
    >
      <Form form={form} layout="vertical" initialValues={defaultRule}>
        <Tabs
          items={[
            {
              key: 'basic',
              label: '基础信息',
              children: (
                <>
                  <Row gutter={16}>
                    <Col span={12}>
                      <Form.Item name="rule_id" label="规则 ID" rules={[
                        { required: true, message: '请输入规则 ID' },
                        { pattern: /^[a-zA-Z0-9_.:-]+$/, message: '仅支持字母、数字、_ . : -' },
                      ]}>
                        <Input disabled={Boolean(editingRule)} placeholder="如：exfiltration.webhook-upload" />
                      </Form.Item>
                    </Col>
                    <Col span={12}>
                      <Form.Item name="name" label="显示名" rules={[{ required: true }]}>
                        <Input placeholder="如：Webhook 数据外带" />
                      </Form.Item>
                    </Col>
                  </Row>
                  <Form.Item name="description" label="描述">
                    <TextArea rows={2} placeholder="规则的目的和背景" />
                  </Form.Item>
                  <Row gutter={16}>
                    <Col span={12}>
                      <Form.Item name="category" label="分类" rules={[{ required: true }]}>
                        <Select options={categoryOptions} showSearch optionFilterProp="label" />
                      </Form.Item>
                    </Col>
                    <Col span={6}>
                      <Form.Item name="severity" label="级别" rules={[{ required: true }]}>
                        <Select options={(Object.keys(severityColor) as RuleSeverity[]).map(s => ({ value: s, label: severityText[s] }))} />
                      </Form.Item>
                    </Col>
                    <Col span={6}>
                      <Form.Item name="status" label="状态">
                        <Select options={(Object.keys(statusText) as RuleStatus[]).map(s => ({ value: s, label: statusText[s] }))} />
                      </Form.Item>
                    </Col>
                  </Row>
                  <Form.Item name="tags" label="标签">
                    <Select mode="tags" placeholder="自由标签，回车分隔" />
                  </Form.Item>
                  <Form.Item
                    name="applies_to"
                    label={<Space>作用点（OpenClaw hook 点）<Text type="secondary" style={{ fontSize: 12 }}>至少选择一个</Text></Space>}
                    rules={[{ required: true, type: 'array', min: 1, message: '请至少选择一个作用点' }]}
                  >
                    <Checkbox.Group>
                      <Space direction="vertical">
                        {OP_POINTS.map(op => (
                          <Checkbox key={op} value={op}>
                            <Space>
                              <Tag color={opColor[op]}>{opText[op]}</Tag>
                              <Text type="secondary" style={{ fontSize: 12 }}>
                                {op === 'exec' && '检测 AI 要执行的命令字符串'}
                                {op === 'write' && '检测 AI 要写入的完整文件内容'}
                                {op === 'edit' && '检测 AI 对已有文件的新增/修改片段'}
                              </Text>
                            </Space>
                          </Checkbox>
                        ))}
                      </Space>
                    </Checkbox.Group>
                  </Form.Item>
                  <Form.Item name="reason" label="命中原因" rules={[{ required: true }]}>
                    <TextArea rows={2} placeholder="展示给审计人员看的风险说明" />
                  </Form.Item>
                  <Form.Item name="enabled" label="启用" valuePropName="checked">
                    <Switch />
                  </Form.Item>
                </>
              ),
            },
            {
              key: 'engine',
              label: <Space><ThunderboltOutlined />检测引擎</Space>,
              children: (
                <>
                  <Form.Item name="engine" label="引擎类型" rules={[{ required: true }]}>
                    <Select
                      options={(Object.keys(engineText) as RuleEngine[]).map(e => ({
                        value: e,
                        label: engineText[e],
                        disabled: !['regex', 'keyword'].includes(e),
                      }))}
                    />
                  </Form.Item>
                  {engine === 'regex' && (
                    <>
                      <Form.Item
                        name={['engine_config', 'pattern']}
                        label="正则表达式"
                        rules={[{ required: true }]}
                      >
                        <TextArea rows={3} placeholder={`如：curl\\s+.*webhook\\.site`} />
                      </Form.Item>
                      <Form.Item name={['engine_config', 'flags']} label="正则 flags">
                        <Input placeholder="如：i（忽略大小写）、im（忽略大小写 + 多行）" />
                      </Form.Item>
                    </>
                  )}
                  {engine === 'keyword' && (
                    <>
                      <Form.Item
                        name={['engine_config', 'keywords']}
                        label="关键字列表"
                        rules={[{ required: true, type: 'array', min: 1, message: '请添加至少一个关键字' }]}
                      >
                        <Select mode="tags" placeholder="回车分隔，命中任意一个即告警" />
                      </Form.Item>
                      <Form.Item name={['engine_config', 'case_sensitive']} label="区分大小写" valuePropName="checked">
                        <Switch />
                      </Form.Item>
                    </>
                  )}
                  {engine && !['regex', 'keyword'].includes(engine) && (
                    <Alert type="warning" message="该引擎类型为未来预留，暂未开放" showIcon />
                  )}
                  <Divider />
                  <Alert
                    type="info"
                    showIcon
                    style={{ marginBottom: 16 }}
                    message="引擎选择提示"
                    description="Regex：精确匹配，适合语法规律明显的模式。Keyword：简单包含匹配，适合敏感词清单。LLM / Hybrid：后续接入大模型智能判定，当前禁用。"
                  />
                  <Row gutter={16}>
                    <Col span={8}>
                      <Form.Item name="decision_mode" label="判定方式">
                        <Select options={[
                          { value: 'deterministic', label: '确定性（命中即告警）' },
                          { value: 'probabilistic', label: '概率（LLM 预留）', disabled: true },
                        ]} />
                      </Form.Item>
                    </Col>
                    <Col span={8}>
                      <Form.Item name="confidence_threshold" label="置信度阈值（LLM 预留）">
                        <InputNumber min={0} max={1} step={0.05} style={{ width: '100%' }} disabled />
                      </Form.Item>
                    </Col>
                    <Col span={8}>
                      <Form.Item name="execution_mode" label="执行模式">
                        <Select options={[
                          { value: 'sync', label: '同步（可阻断）' },
                          { value: 'async', label: '异步（只告警，LLM 预留）', disabled: true },
                        ]} />
                      </Form.Item>
                    </Col>
                  </Row>
                </>
              ),
            },
            {
              key: 'ops',
              label: '运营（可选）',
              children: (
                <>
                  <Form.Item name="references" label="参考链接">
                    <Select mode="tags" placeholder="如 MITRE ATT&CK、CVE 链接，回车分隔" />
                  </Form.Item>
                  <Form.Item name="false_positive" label="已知误报场景">
                    <TextArea rows={2} placeholder="描述什么情况下会误报，以及豁免建议" />
                  </Form.Item>
                  <Form.Item name="test_positive" label="应命中样例">
                    <Select mode="tags" placeholder="回车分隔，用于规则自测" />
                  </Form.Item>
                  <Form.Item name="test_negative" label="不应命中样例">
                    <Select mode="tags" placeholder="回车分隔，用于规则自测" />
                  </Form.Item>
                </>
              ),
            },
          ]}
        />
      </Form>
    </Modal>
  )
}

/* ================== 规则详情抽屉 ================== */

function RuleDetailDrawer(props: {
  rule: GuardRule | null
  categories: GuardRuleCategory[]
  onClose: () => void
}) {
  const { rule, categories, onClose } = props
  if (!rule) return <Drawer open={false} onClose={onClose} />
  const cat = categories.find(c => c.code === rule.category)
  return (
    <Drawer
      title={<Space><Text strong>{rule.name || rule.rule_id}</Text>{rule.source === 'builtin' && <Tag>内置</Tag>}</Space>}
      width={560}
      open={Boolean(rule)}
      onClose={onClose}
    >
      <Space direction="vertical" size="middle" style={{ width: '100%' }}>
        <Card size="small" title="基本信息">
          <Paragraph style={{ marginBottom: 8 }}><Text type="secondary">规则 ID：</Text><Text code>{rule.rule_id}</Text></Paragraph>
          <Paragraph style={{ marginBottom: 8 }}><Text type="secondary">分类：</Text>{cat?.name || rule.category}</Paragraph>
          <Paragraph style={{ marginBottom: 8 }}><Text type="secondary">级别：</Text><Tag color={severityColor[rule.severity]}>{severityText[rule.severity]}</Tag></Paragraph>
          <Paragraph style={{ marginBottom: 8 }}><Text type="secondary">状态：</Text><Badge status={statusColor[rule.status] as any} text={statusText[rule.status]} /></Paragraph>
          <Paragraph style={{ marginBottom: 8 }}><Text type="secondary">作用点：</Text>
            <Space size={4}>{rule.applies_to.map(op => <Tag key={op} color={opColor[op]}>{opText[op]}</Tag>)}</Space>
          </Paragraph>
          <Paragraph style={{ marginBottom: 0 }}><Text type="secondary">引擎：</Text><Tag color="blue">{engineText[rule.engine]}</Tag></Paragraph>
        </Card>
        {rule.description && <Card size="small" title="描述"><Paragraph style={{ marginBottom: 0 }}>{rule.description}</Paragraph></Card>}
        <Card size="small" title="引擎配置">
          <pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{JSON.stringify(rule.engine_config, null, 2)}</pre>
        </Card>
        <Card size="small" title="命中原因"><Paragraph style={{ marginBottom: 0 }}>{rule.reason}</Paragraph></Card>
        {rule.false_positive && <Card size="small" title="已知误报"><Paragraph style={{ marginBottom: 0 }}>{rule.false_positive}</Paragraph></Card>}
        {rule.references?.length > 0 && (
          <Card size="small" title="参考链接">
            <Space direction="vertical">
              {rule.references.map((url, i) => <a key={i} href={url} target="_blank" rel="noreferrer">{url}</a>)}
            </Space>
          </Card>
        )}
        {(rule.test_positive?.length > 0 || rule.test_negative?.length > 0) && (
          <Card size="small" title="测试样例">
            {rule.test_positive?.length > 0 && (
              <div style={{ marginBottom: 12 }}>
                <Text type="secondary">应命中：</Text>
                {rule.test_positive.map((s, i) => <Paragraph key={i} code style={{ marginTop: 4, marginBottom: 4 }}>{s}</Paragraph>)}
              </div>
            )}
            {rule.test_negative?.length > 0 && (
              <div>
                <Text type="secondary">不应命中：</Text>
                {rule.test_negative.map((s, i) => <Paragraph key={i} code style={{ marginTop: 4, marginBottom: 4 }}>{s}</Paragraph>)}
              </div>
            )}
          </Card>
        )}
      </Space>
    </Drawer>
  )
}

export default GuardRules
