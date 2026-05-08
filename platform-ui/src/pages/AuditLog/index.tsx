import { useEffect, useState } from 'react'
import { Table, Tag, Input, Select, Space, Card, Statistic, Row, Col, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import dayjs from 'dayjs'
import utc from 'dayjs/plugin/utc'
import timezone from 'dayjs/plugin/timezone'

dayjs.extend(utc)
dayjs.extend(timezone)

const { Search } = Input

interface CommandEvent {
  id: number
  event_id: string
  pod_id: string
  cluster_name: string
  namespace: string
  command: string
  tool_name: string
  rule_id: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  reason: string
  category: string
  action: 'allow' | 'block'
  event_time: string
  session_key: string
}

const severityColor: Record<string, string> = {
  critical: 'red',
  high: 'orange',
  medium: 'gold',
  low: 'blue',
}

const severityText: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
}

const categoryText: Record<string, string> = {
  'reverse-shell': '反弹Shell',
  'system-destruction': '系统破坏',
  'download-execute': '下载执行',
  'credential-theft': '凭证窃取',
  'privilege-escalation': '权限提升',
  'process-injection': '进程注入',
  'kernel-module': '内核模块',
  'firewall': '防火墙',
  'log-tampering': '日志篡改',
  'persistence': '持久化',
  'obfuscation': '编码混淆',
}

const AuditLog = () => {
  const [events, setEvents] = useState<CommandEvent[]>([])
  const [loading, setLoading] = useState(false)
  const [filters, setFilters] = useState({
    pod_id: '',
    severity: '',
    action: '',
    limit: 200
  })
  const [stats, setStats] = useState({ total: 0, critical: 0, high: 0, blocked: 0 })

  const fetchEvents = async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams()
      if (filters.pod_id) params.append('pod_id', filters.pod_id)
      if (filters.severity) params.append('severity', filters.severity)
      if (filters.action) params.append('action', filters.action)
      params.append('limit', filters.limit.toString())

      const response = await fetch(`/api/v1/platform/runtime-audit-logs?${params}`)
      const data = await response.json()
      const list = Array.isArray(data) ? data : []
      setEvents(list)
      setStats({
        total: list.length,
        critical: list.filter((e: CommandEvent) => e.severity === 'critical').length,
        high: list.filter((e: CommandEvent) => e.severity === 'high').length,
        blocked: list.filter((e: CommandEvent) => e.action === 'block').length,
      })
    } catch (error) {
      console.error('Failed to fetch command events:', error)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchEvents() }, [])

  const columns: ColumnsType<CommandEvent> = [
    {
      title: '时间',
      dataIndex: 'event_time',
      key: 'event_time',
      width: 180,
      render: (t: string) => dayjs(t).utcOffset(480).format('YYYY/MM/DD HH:mm:ss'),
      sorter: (a, b) => dayjs(a.event_time).unix() - dayjs(b.event_time).unix(),
      defaultSortOrder: 'descend',
    },
    {
      title: '威胁等级',
      dataIndex: 'severity',
      key: 'severity',
      width: 90,
      render: (s: string) => <Tag color={severityColor[s]}>{severityText[s] || s}</Tag>,
    },
    {
      title: '处置',
      dataIndex: 'action',
      key: 'action',
      width: 80,
      render: (a: string) => (
        <Tag color={a === 'block' ? 'red' : 'default'}>{a === 'block' ? '已阻断' : '已记录'}</Tag>
      ),
    },
    {
      title: '类别',
      dataIndex: 'category',
      key: 'category',
      width: 120,
      render: (c: string) => categoryText[c] || c,
    },
    {
      title: '工具',
      dataIndex: 'tool_name',
      key: 'tool_name',
      width: 70,
      render: (t: string) => <Tag>{t}</Tag>,
    },
    {
      title: '规则',
      dataIndex: 'rule_id',
      key: 'rule_id',
      width: 220,
      ellipsis: true,
      render: (r: string, record) => <span title={record.reason}>{r}</span>,
    },
    {
      title: 'Pod',
      dataIndex: 'pod_id',
      key: 'pod_id',
      width: 200,
      ellipsis: true,
    },
    {
      title: '命令',
      dataIndex: 'command',
      key: 'command',
      render: (cmd: string) => {
        const long = cmd && cmd.length > 200
        if (!long) {
          return (
            <pre style={{
              fontFamily: 'monospace', fontSize: 12, margin: 0,
              whiteSpace: 'pre-wrap', wordBreak: 'break-all',
              maxHeight: 80, overflow: 'auto',
            }}>{cmd}</pre>
          )
        }
        return (
          <Typography.Paragraph
            ellipsis={{ rows: 2, expandable: 'collapsible', symbol: (expanded) => expanded ? '收起' : '展开全部' }}
            style={{
              fontFamily: 'monospace', fontSize: 12, marginBottom: 0,
              whiteSpace: 'pre-wrap', wordBreak: 'break-all',
            }}
          >
            {cmd}
          </Typography.Paragraph>
        )
      },
    },
  ]

  return (
    <div style={{ padding: '24px' }}>
      <h2 style={{ marginBottom: '24px' }}>危险命令审计</h2>

      <Row gutter={16} style={{ marginBottom: '24px' }}>
        <Col span={6}>
          <Card><Statistic title="总事件数" value={stats.total} /></Card>
        </Col>
        <Col span={6}>
          <Card><Statistic title="严重" value={stats.critical} valueStyle={{ color: '#cf1322' }} /></Card>
        </Col>
        <Col span={6}>
          <Card><Statistic title="高危" value={stats.high} valueStyle={{ color: '#fa8c16' }} /></Card>
        </Col>
        <Col span={6}>
          <Card><Statistic title="已阻断" value={stats.blocked} valueStyle={{ color: '#cf1322' }} /></Card>
        </Col>
      </Row>

      <Card style={{ marginBottom: '16px' }}>
        <Space wrap>
          <Search
            placeholder="Pod ID"
            style={{ width: 220 }}
            onSearch={(value) => setFilters({ ...filters, pod_id: value })}
          />
          <Select
            placeholder="威胁等级"
            style={{ width: 120 }}
            allowClear
            onChange={(value) => setFilters({ ...filters, severity: value || '' })}
          >
            <Select.Option value="critical">严重</Select.Option>
            <Select.Option value="high">高危</Select.Option>
            <Select.Option value="medium">中危</Select.Option>
            <Select.Option value="low">低危</Select.Option>
          </Select>
          <Select
            placeholder="处置结果"
            style={{ width: 120 }}
            allowClear
            onChange={(value) => setFilters({ ...filters, action: value || '' })}
          >
            <Select.Option value="block">已阻断</Select.Option>
            <Select.Option value="allow">已记录</Select.Option>
          </Select>
          <button
            onClick={fetchEvents}
            style={{ padding: '4px 15px', backgroundColor: '#1890ff', color: 'white', border: 'none', borderRadius: '2px', cursor: 'pointer' }}
          >
            查询
          </button>
        </Space>
      </Card>

      <Table
        columns={columns}
        dataSource={events}
        rowKey="id"
        loading={loading}
        pagination={{ pageSize: 20, showSizeChanger: true, showTotal: (total) => `共 ${total} 条记录` }}
        scroll={{ x: 1200 }}
      />
    </div>
  )
}

export default AuditLog
