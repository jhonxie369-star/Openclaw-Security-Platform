import { useMemo, useState } from 'react'
import { Badge, Button, Input, Select, Space, Table, Tag, Typography } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import type { Key } from 'react'
import { SearchOutlined } from '@ant-design/icons'

const { Text } = Typography

export interface SelectableMachine {
  pod_id: string
  agent_id?: string | null
  display_name?: string | null
  hostname?: string | null
  cluster_name?: string | null
  namespace?: string | null
  pod_ip?: string | null
  status?: 'active' | 'inactive' | string
  guard_plugin_version?: string | null
  labels?: Record<string, string>
  last_heartbeat?: string
}

/**
 * 以 agent_id / pod_id 作为选择值（agent_id 优先）
 */
function machineValue(m: SelectableMachine): string {
  return m.agent_id || m.pod_id
}

export interface MachineSelectorProps {
  machines: SelectableMachine[]
  value: string[]                          // 已选的 agent_id / pod_id 列表
  onChange: (next: string[]) => void
  disabled?: boolean
  pageSize?: number
  height?: number                          // 表格可滚动区高度
  emptyText?: string
  /** 显示选中的机器徽标上方（默认 true） */
  showSummary?: boolean
}

/**
 * 通用机器多选器：带搜索、过滤、分页、全选。
 *
 * 比 Select[mode=multiple] 更适合几十台到几百台机器场景。
 */
export function MachineSelector({
  machines,
  value,
  onChange,
  disabled,
  pageSize = 10,
  height = 360,
  emptyText = '没有可选的机器',
  showSummary = true,
}: MachineSelectorProps) {
  const [keyword, setKeyword] = useState('')
  const [clusterFilter, setClusterFilter] = useState<string>('all')
  const [namespaceFilter, setNamespaceFilter] = useState<string>('all')
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'inactive'>('all')

  const clusters = useMemo(() =>
    Array.from(new Set(machines.map(m => m.cluster_name || '').filter(Boolean))).sort(),
    [machines],
  )
  const namespaces = useMemo(() =>
    Array.from(new Set(
      machines
        .filter(m => clusterFilter === 'all' || m.cluster_name === clusterFilter)
        .map(m => m.namespace || '')
        .filter(Boolean),
    )).sort(),
    [machines, clusterFilter],
  )

  const filtered = useMemo(() => {
    const q = keyword.trim().toLowerCase()
    return machines.filter(m => {
      if (clusterFilter !== 'all' && m.cluster_name !== clusterFilter) return false
      if (namespaceFilter !== 'all' && m.namespace !== namespaceFilter) return false
      if (statusFilter !== 'all' && m.status !== statusFilter) return false
      if (q) {
        const haystack = [
          m.display_name, m.hostname, m.pod_id, m.agent_id, m.pod_ip,
          m.cluster_name, m.namespace,
          ...Object.entries(m.labels || {}).map(([k, v]) => `${k}=${v}`),
        ].map(s => String(s || '').toLowerCase()).join(' ')
        if (!haystack.includes(q)) return false
      }
      return true
    })
  }, [machines, keyword, clusterFilter, namespaceFilter, statusFilter])

  const selectedSet = useMemo(() => new Set(value), [value])

  const columns: ColumnsType<SelectableMachine> = [
    {
      title: '机器',
      key: 'machine',
      render: (_, m) => (
        <Space direction="vertical" size={0}>
          <Text strong>{m.display_name || m.hostname || m.pod_id}</Text>
          <Text type="secondary" code style={{ fontSize: 11 }}>{machineValue(m)}</Text>
        </Space>
      ),
    },
    {
      title: '集群 / 命名空间',
      key: 'ns',
      width: 180,
      render: (_, m) => <Text style={{ fontSize: 12 }}>{m.cluster_name || '-'} / {m.namespace || '-'}</Text>,
    },
    {
      title: 'IP',
      dataIndex: 'pod_ip',
      width: 140,
      render: (v: string) => <Text style={{ fontSize: 12 }}>{v || '-'}</Text>,
    },
    {
      title: '版本',
      dataIndex: 'guard_plugin_version',
      width: 90,
      render: (v?: string) => v ? <Text code style={{ fontSize: 11 }}>{v}</Text> : <Text type="secondary">-</Text>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 80,
      render: (status?: string) =>
        status === 'active'
          ? <Badge status="success" text="在线" />
          : <Badge status="default" text="离线" />,
    },
    {
      title: '标签',
      key: 'labels',
      width: 180,
      render: (_, m) => {
        const entries = Object.entries(m.labels || {})
          .filter(([k]) => !['cluster', 'env', 'hostname', 'os'].includes(k))
        if (entries.length === 0) return <Text type="secondary" style={{ fontSize: 11 }}>-</Text>
        return (
          <Space size={2} wrap style={{ maxWidth: 170 }}>
            {entries.slice(0, 2).map(([k, v]) => (
              <Tag key={k} color="geekblue" style={{ fontSize: 10, margin: 0 }}>{k}={v}</Tag>
            ))}
            {entries.length > 2 && <Text type="secondary" style={{ fontSize: 10 }}>+{entries.length - 2}</Text>}
          </Space>
        )
      },
    },
  ]

  const selectAllFiltered = () => {
    const merged = new Set(value)
    filtered.forEach(m => merged.add(machineValue(m)))
    onChange(Array.from(merged))
  }

  const clearAllFiltered = () => {
    const filteredSet = new Set(filtered.map(machineValue))
    onChange(value.filter(v => !filteredSet.has(v)))
  }

  const invertFiltered = () => {
    const merged = new Set(value)
    filtered.forEach(m => {
      const v = machineValue(m)
      if (merged.has(v)) merged.delete(v)
      else merged.add(v)
    })
    onChange(Array.from(merged))
  }

  const clearAll = () => onChange([])

  return (
    <div style={{ border: '1px solid #e8e8e8', borderRadius: 4, padding: 12, opacity: disabled ? 0.5 : 1, pointerEvents: disabled ? 'none' : 'auto' }}>
      <Space wrap size={8} style={{ marginBottom: 8, width: '100%' }}>
        <Input
          allowClear
          prefix={<SearchOutlined />}
          placeholder="搜索机器名 / agent_id / IP / 标签"
          value={keyword}
          onChange={e => setKeyword(e.target.value)}
          style={{ width: 240 }}
        />
        <Select
          value={clusterFilter}
          onChange={v => { setClusterFilter(v); setNamespaceFilter('all') }}
          style={{ width: 140 }}
          options={[
            { value: 'all', label: '全部集群' },
            ...clusters.map(c => ({ value: c, label: c })),
          ]}
        />
        <Select
          value={namespaceFilter}
          onChange={setNamespaceFilter}
          style={{ width: 140 }}
          options={[
            { value: 'all', label: '全部命名空间' },
            ...namespaces.map(n => ({ value: n, label: n })),
          ]}
        />
        <Select
          value={statusFilter}
          onChange={setStatusFilter}
          style={{ width: 100 }}
          options={[
            { value: 'all', label: '全部状态' },
            { value: 'active', label: '在线' },
            { value: 'inactive', label: '离线' },
          ]}
        />
      </Space>

      {showSummary && (
        <Space style={{ marginBottom: 8 }} wrap>
          <Text>已选 <Text strong style={{ color: '#1677ff' }}>{value.length}</Text> 台</Text>
          <Text type="secondary">· 当前过滤：{filtered.length} 台</Text>
          <Button size="small" onClick={selectAllFiltered} disabled={filtered.length === 0}>全选当前</Button>
          <Button size="small" onClick={invertFiltered} disabled={filtered.length === 0}>反选当前</Button>
          <Button size="small" onClick={clearAllFiltered} disabled={filtered.length === 0}>清空当前</Button>
          <Button size="small" danger onClick={clearAll} disabled={value.length === 0}>清空全部</Button>
        </Space>
      )}

      <Table
        size="small"
        rowKey={r => machineValue(r)}
        columns={columns}
        dataSource={filtered}
        pagination={{ pageSize, showSizeChanger: true, size: 'small' }}
        scroll={{ y: height, x: 800 }}
        locale={{ emptyText }}
        rowSelection={{
          selectedRowKeys: Array.from(selectedSet) as Key[],
          onChange: (keys) => onChange(keys.map(k => String(k))),
          preserveSelectedRowKeys: true,
          columnWidth: 40,
        }}
      />
    </div>
  )
}

export default MachineSelector
