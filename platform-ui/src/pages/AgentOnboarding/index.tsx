import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Badge, Button, Card, Col, Form, Input, InputNumber, Popconfirm, Result, Row,
  Space, Steps, Table, Tabs, Tag, Typography, message,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import {
  ApiOutlined, CheckCircleOutlined, CloudServerOutlined, CopyOutlined,
  KeyOutlined, LoadingOutlined, ReloadOutlined, RocketOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'
import {
  createEnrollmentToken, getEnrollmentTokens, revokeEnrollmentToken,
  type EnrollmentToken, type EnrollmentTokenPayload,
} from '@/api/guardRules'
import { getMachineList } from '@/api/threat'

const { Paragraph, Text, Title } = Typography

const getDefaultPlatformUrl = () => {
  if (typeof window !== 'undefined' && window.location.origin) return window.location.origin
  return 'http://127.0.0.1:3300'
}

const AgentOnboarding = () => {
  const [form] = Form.useForm<EnrollmentTokenPayload & { platformUrl: string }>()
  const [tokens, setTokens] = useState<EnrollmentToken[]>([])
  const [createdToken, setCreatedToken] = useState<EnrollmentToken | null>(null)
  const [loading, setLoading] = useState(false)
  const [creating, setCreating] = useState(false)

  // 接入监控：令牌生成后每 5s 轮询，检测是否有新 agent 上线
  const [watchingAgent, setWatchingAgent] = useState<string | null>(null)
  const [agentOnlineAt, setAgentOnlineAt] = useState<string | null>(null)
  const [beforePodIds, setBeforePodIds] = useState<Set<string>>(new Set())

  const defaultPlatformUrl = useMemo(() => getDefaultPlatformUrl(), [])
  const platformUrl = Form.useWatch('platformUrl', form) || defaultPlatformUrl
  const tokenValue = createdToken?.token || '<ENROLLMENT_TOKEN>'

  const configJson = useMemo(() => JSON.stringify({
    platformUrl,
    mode: 'online',
    verifySsl: platformUrl.startsWith('https://'),
    enrollmentToken: tokenValue,
  }, null, 2), [platformUrl, tokenValue])

  const sshScript = useMemo(() => `mkdir -p ~/.openclaw/guard-client
cat > ~/.openclaw/guard-client/config.json <<'EOF'
${configJson}
EOF
chmod 600 ~/.openclaw/guard-client/config.json
openclaw plugins install ~/guard-client-1.0.0.tgz --force --dangerously-force-unsafe-install
openclaw gateway restart`, [configJson])

  const currentStep = useMemo(() => {
    if (!createdToken) return 0
    if (!agentOnlineAt) return 1
    return 2
  }, [createdToken, agentOnlineAt])

  const fetchTokens = async () => {
    setLoading(true)
    try {
      setTokens(await getEnrollmentTokens())
    } catch (error) {
      console.error(error)
      message.error('加载注册令牌失败')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchTokens() }, [])

  // 监听是否有新 agent 上线（令牌生成后开始轮询）
  useEffect(() => {
    if (!watchingAgent) return
    const timer = setInterval(async () => {
      try {
        const pods = await getMachineList()
        const current = Array.isArray(pods) ? pods : []
        const newlyOnline = current.find((p: any) => !beforePodIds.has(p.pod_id) && p.status === 'active')
        if (newlyOnline) {
          setAgentOnlineAt(new Date().toISOString())
          setWatchingAgent(null)  // 停止轮询
          message.success(`检测到新 Agent 上线：${newlyOnline.display_name || newlyOnline.pod_id}`)
        }
      } catch {
        // 静默失败
      }
    }, 5000)
    return () => clearInterval(timer)
  }, [watchingAgent, beforePodIds])

  const submit = async () => {
    const values = await form.validateFields()
    setCreating(true)
    try {
      // 先记录当前所有 pod_id，用于后续识别"新上线"
      try {
        const pods = await getMachineList()
        setBeforePodIds(new Set((Array.isArray(pods) ? pods : []).map((p: any) => p.pod_id)))
      } catch { /* 失败不影响主流程 */ }

      const token = await createEnrollmentToken({
        description: values.description,
        max_uses: values.max_uses,
        expires_in_hours: values.expires_in_hours,
      })
      setCreatedToken(token)
      setWatchingAgent(token.token || null)
      message.success('注册令牌已生成，仅本次可见')
      await fetchTokens()
    } catch (error) {
      console.error(error)
      message.error('生成注册令牌失败')
    } finally {
      setCreating(false)
    }
  }

  const resetFlow = () => {
    setCreatedToken(null)
    setAgentOnlineAt(null)
    setWatchingAgent(null)
    setBeforePodIds(new Set())
    form.resetFields()
  }

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text).then(
      () => message.success(`${label} 已复制`),
      () => message.error('复制失败，请手动复制'),
    )
  }

  const columns: ColumnsType<EnrollmentToken> = [
    {
      title: 'Token',
      dataIndex: 'token_hint',
      render: (value: string) => <Text code>{value || '-'}</Text>,
    },
    { title: '说明', dataIndex: 'description', render: (value: string | null) => value || '-' },
    {
      title: '使用',
      render: (_, row) => row.max_uses === -1 ? `${row.used_count || 0} / 不限` : `${row.used_count || 0} / ${row.max_uses}`,
    },
    {
      title: '状态',
      render: (_, row) => {
        if (row.revoked_at) return <Tag color="volcano">已注销</Tag>
        if (row.locked_until && dayjs(row.locked_until).isAfter(dayjs())) return <Tag color="red">已锁定</Tag>
        if (row.expires_at && dayjs(row.expires_at).isBefore(dayjs())) return <Tag>已过期</Tag>
        if (row.max_uses === -1) return <Tag color="green">无限可用</Tag>
        if ((row.used_count || 0) >= row.max_uses) return <Tag>已用尽</Tag>
        return <Tag color="green">可用</Tag>
      },
    },
    {
      title: '过期时间',
      dataIndex: 'expires_at',
      render: (value: string | null) => value ? dayjs(value).format('YYYY/MM/DD HH:mm:ss') : '不过期',
    },
    {
      title: '操作',
      key: 'actions',
      width: 100,
      render: (_, row) => {
        const revoked = !!row.revoked_at
        return (
          <Popconfirm
            title="注销该 enrollment token？"
            description={revoked ? '已注销' : '注销后不再能用于注册新机器（历史记录保留）'}
            onConfirm={async () => {
              if (!row.token_hint) return
              try {
                await revokeEnrollmentToken(row.token_hint)
                message.success('已注销')
                fetchTokens()
              } catch (err: any) {
                message.error(err?.response?.data?.error || '注销失败')
              }
            }}
            disabled={revoked}
            okText="注销"
            okButtonProps={{ danger: true }}
            cancelText="取消"
          >
            <Button size="small" danger disabled={revoked}>
              {revoked ? '已注销' : '注销'}
            </Button>
          </Popconfirm>
        )
      },
    },
  ]

  return (
    <div>
      <Space align="center" style={{ marginBottom: 16 }}>
        <CloudServerOutlined style={{ fontSize: 24, color: '#55a722' }} />
        <div>
          <Title level={2} style={{ margin: 0 }}>Agent 接入</Title>
          <Text type="secondary">三步完成接入：生成令牌 → 下发配置 → 等待上线</Text>
        </div>
      </Space>

      <Card style={{ marginBottom: 16 }}>
        <Steps
          current={currentStep}
          items={[
            { title: '生成注册令牌', icon: <KeyOutlined /> },
            {
              title: '在目标机器执行安装',
              icon: watchingAgent ? <LoadingOutlined /> : <ApiOutlined />,
            },
            { title: '确认 Agent 上线', icon: <CheckCircleOutlined /> },
          ]}
        />
      </Card>

      {/* Step 1: 生成令牌 */}
      <Row gutter={16}>
        <Col xs={24} lg={10}>
          <Card title={<Space><KeyOutlined />步骤 1：生成注册令牌</Space>}>
            <Form
              form={form}
              layout="vertical"
              disabled={Boolean(createdToken)}
              initialValues={{ platformUrl: defaultPlatformUrl, max_uses: 1, expires_in_hours: 24 }}
            >
              <Form.Item name="platformUrl" label="平台地址" rules={[{ required: true }]}>
                <Input placeholder="https://platform.example.com:3300" />
              </Form.Item>
              <Form.Item name="description" label="说明">
                <Input placeholder="用途描述，如：生产环境首批 / 临时测试机 / 某项目专用" />
              </Form.Item>
              <Row gutter={12}>
                <Col span={12}>
                  <Form.Item name="max_uses" label="可注册次数" rules={[{ required: true }]}>
                    <InputNumber min={1} max={100000} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="expires_in_hours" label="有效期(小时)" rules={[{ required: true }]}>
                    <InputNumber min={1} max={8760} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
              </Row>
              {!createdToken ? (
                <Button type="primary" icon={<KeyOutlined />} loading={creating} onClick={submit} block size="large">
                  生成注册令牌
                </Button>
              ) : (
                <Button icon={<ReloadOutlined />} onClick={resetFlow} block>
                  接入新机器（重置）
                </Button>
              )}
            </Form>
            {createdToken?.token && (
              <Alert
                style={{ marginTop: 16 }}
                type="success"
                showIcon
                message="注册令牌已生成（仅本次可见）"
                description={
                  <Space direction="vertical" style={{ width: '100%' }}>
                    <Text code style={{ fontSize: 12, wordBreak: 'break-all' }}>{createdToken.token}</Text>
                    <Button size="small" icon={<CopyOutlined />} onClick={() => copyToClipboard(createdToken.token!, '令牌')}>复制令牌</Button>
                  </Space>
                }
              />
            )}
          </Card>
        </Col>

        {/* Step 2: 配置与脚本 */}
        <Col xs={24} lg={14}>
          <Card
            title={<Space><ApiOutlined />步骤 2：在目标机器执行</Space>}
            extra={watchingAgent && <Badge status="processing" text="等待 Agent 上线中..." />}
          >
            {!createdToken ? (
              <Result
                icon={<KeyOutlined style={{ color: '#ccc' }} />}
                title="尚未生成令牌"
                subTitle="请先在左侧生成注册令牌，之后此处会显示接入配置和脚本。"
              />
            ) : (
              <Tabs
                items={[
                  {
                    key: 'script',
                    label: '一键安装脚本（推荐）',
                    children: (
                      <>
                        <Paragraph type="secondary">
                          把 <Text code>guard-client-1.0.0.tgz</Text> 放到目标机器家目录后，复制下面脚本整段执行：
                        </Paragraph>
                        <div style={{ position: 'relative' }}>
                          <Button
                            size="small"
                            icon={<CopyOutlined />}
                            onClick={() => copyToClipboard(sshScript, '安装脚本')}
                            style={{ position: 'absolute', top: 8, right: 8, zIndex: 1 }}
                          >
                            复制
                          </Button>
                          <pre style={{ whiteSpace: 'pre-wrap', margin: 0, background: '#0d1117', color: 'rgba(230, 237, 243, 0.9)', padding: 16, borderRadius: 6, border: '1px solid #30363d' }}>
                            {sshScript}
                          </pre>
                        </div>
                      </>
                    ),
                  },
                  {
                    key: 'config',
                    label: '手动配置',
                    children: (
                      <>
                        <Paragraph type="secondary">
                          在目标机器写入以下配置到 <Text code>~/.openclaw/guard-client/config.json</Text>（独立目录，升级插件时不会丢失），首次启动后 Agent 会用 enrollmentToken 换取长期 agentToken 并自动回写配置。
                        </Paragraph>
                        <div style={{ position: 'relative' }}>
                          <Button
                            size="small"
                            icon={<CopyOutlined />}
                            onClick={() => copyToClipboard(configJson, '配置')}
                            style={{ position: 'absolute', top: 8, right: 8, zIndex: 1 }}
                          >
                            复制
                          </Button>
                          <pre style={{ whiteSpace: 'pre-wrap', margin: 0, background: '#0d1117', color: 'rgba(230, 237, 243, 0.9)', padding: 16, borderRadius: 6, border: '1px solid #30363d' }}>
                            {configJson}
                          </pre>
                        </div>
                      </>
                    ),
                  },
                ]}
              />
            )}
          </Card>
        </Col>
      </Row>

      {/* Step 3: 上线确认 */}
      {createdToken && (
        <Card title={<Space><RocketOutlined />步骤 3：确认 Agent 上线</Space>} style={{ marginTop: 16 }}>
          {agentOnlineAt ? (
            <Result
              status="success"
              title="Agent 已成功接入！"
              subTitle={`上线时间：${dayjs(agentOnlineAt).format('YYYY/MM/DD HH:mm:ss')}，可前往机器管理查看详情并下发策略。`}
              extra={[
                <Button key="machine" type="primary" onClick={() => (window.location.href = '/web/machine-management')}>去机器管理</Button>,
                <Button key="new" onClick={resetFlow}>接入另一台机器</Button>,
              ]}
            />
          ) : (
            <Result
              icon={<LoadingOutlined />}
              title="等待 Agent 首次上报..."
              subTitle="Agent 启动后约 30 秒内会发送首次 heartbeat。此页面每 5 秒自动检测一次。"
            />
          )}
        </Card>
      )}

      <Card
        title="注册令牌列表"
        style={{ marginTop: 16 }}
        extra={<Button icon={<ReloadOutlined />} onClick={fetchTokens}>刷新</Button>}
      >
        <Table
          rowKey={(row) => row.token_hint || `${row.created_at}-${row.description}`}
          loading={loading}
          columns={columns}
          dataSource={tokens}
          pagination={{ pageSize: 10 }}
        />
      </Card>
    </div>
  )
}

export default AgentOnboarding
