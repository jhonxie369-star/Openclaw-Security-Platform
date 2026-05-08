import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Button, Card, Col, Divider, Form, Input, Modal, Popconfirm, Radio, Row, Select, Space, Switch,
  Table, Tag, Typography, Upload, message,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import type { UploadFile } from 'antd/es/upload/interface'
import {
  CloudUploadOutlined, DeleteOutlined, ReloadOutlined, RocketOutlined, StarFilled, StarOutlined, ThunderboltOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'
import {
  deleteAgentRelease, getAgentReleases, rolloutVersion, setReleaseLatest, uploadAgentRelease,
  type AgentRelease,
} from '@/api/agentReleases'
import { getMachineList } from '@/api/threat'
import type { MachineInfo } from '@/types/dashboard'
import MachineSelector from '@/components/MachineSelector'

const { Text, Title } = Typography

const formatSize = (bytes: number): string => {
  if (!bytes) return '-'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

const AgentReleases = () => {
  const [releases, setReleases] = useState<AgentRelease[]>([])
  const [pods, setPods] = useState<MachineInfo[]>([])
  const [loading, setLoading] = useState(false)

  // 上传
  const [uploadOpen, setUploadOpen] = useState(false)
  const [uploadForm] = Form.useForm<{ version: string; release_notes: string; set_latest: boolean }>()
  const [uploadFile, setUploadFile] = useState<UploadFile | null>(null)
  const [uploading, setUploading] = useState(false)

  // 下发面板状态
  const [targetVersion, setTargetVersion] = useState<string | null>(null)
  const [rolloutMode, setRolloutMode] = useState<'all' | 'select'>('all')
  const [rolloutOnlyOnline, setRolloutOnlyOnline] = useState(true)
  const [rolloutTargetPods, setRolloutTargetPods] = useState<string[]>([])
  const [rollingOut, setRollingOut] = useState(false)

  // confirm modal
  const [confirmOpen, setConfirmOpen] = useState(false)

  const refresh = async () => {
    setLoading(true)
    try {
      const [rels, podList] = await Promise.all([
        getAgentReleases().catch(() => [] as AgentRelease[]),
        getMachineList().catch(() => [] as MachineInfo[]),
      ])
      setReleases(Array.isArray(rels) ? rels : [])
      setPods(Array.isArray(podList) ? podList : [])
      // 自动选最新版本
      const latest = (rels || []).find(r => r.is_latest)
      if (latest && !targetVersion) setTargetVersion(latest.version)
    } catch (err) {
      console.error(err)
      message.error('加载失败')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { refresh() }, [])

  const latestRelease = useMemo(() => releases.find(r => r.is_latest), [releases])

  const submitUpload = async () => {
    const values = await uploadForm.validateFields()
    if (!uploadFile?.originFileObj) {
      message.warning('请选择要上传的 tgz 文件')
      return
    }
    setUploading(true)
    try {
      await uploadAgentRelease(
        uploadFile.originFileObj as File,
        values.version,
        values.release_notes,
        values.set_latest,
      )
      message.success(`版本 ${values.version} 上传成功`)
      setUploadOpen(false)
      setUploadFile(null)
      uploadForm.resetFields()
      await refresh()
    } catch (err: any) {
      message.error(`上传失败：${err.message}`)
    } finally {
      setUploading(false)
    }
  }

  const toggleLatest = async (rel: AgentRelease, isLatest: boolean) => {
    try {
      await setReleaseLatest(rel.version, isLatest)
      message.success(isLatest ? `${rel.version} 已设为最新` : `${rel.version} 已取消最新标记`)
      await refresh()
    } catch {
      message.error('操作失败')
    }
  }

  const removeRelease = async (rel: AgentRelease) => {
    try {
      await deleteAgentRelease(rel.version)
      message.success('已删除')
      if (targetVersion === rel.version) setTargetVersion(null)
      await refresh()
    } catch {
      message.error('删除失败')
    }
  }

  const openConfirm = () => {
    if (!targetVersion) {
      message.warning('请先选择目标版本')
      return
    }
    if (rolloutMode === 'select' && rolloutTargetPods.length === 0) {
      message.warning('请至少选择一台机器')
      return
    }
    setConfirmOpen(true)
  }

  const confirmRollout = async () => {
    if (!targetVersion) return
    setRollingOut(true)
    try {
      const payload = rolloutMode === 'select'
        ? { target_pods: rolloutTargetPods }
        : { only_online: rolloutOnlyOnline }
      const result = await rolloutVersion(targetVersion, payload)
      message.success(`已为 ${result.affected} 台机器设置目标版本 ${result.target_version}，等待 heartbeat 触发升级`)
      setConfirmOpen(false)
      setRolloutTargetPods([])
    } catch {
      message.error('批量升级失败')
    } finally {
      setRollingOut(false)
    }
  }

  const columns: ColumnsType<AgentRelease> = [
    {
      title: '版本',
      dataIndex: 'version',
      width: 140,
      render: (v: string, row) => (
        <Space>
          <Text strong>{v}</Text>
          {row.is_latest && <Tag color="gold" icon={<StarFilled />}>Latest</Tag>}
        </Space>
      ),
    },
    {
      title: '文件',
      dataIndex: 'tgz_filename',
      width: 240,
      render: (f: string) => <Text code>{f}</Text>,
    },
    {
      title: '大小',
      dataIndex: 'tgz_size',
      width: 100,
      render: formatSize,
    },
    {
      title: 'SHA256',
      dataIndex: 'sha256',
      ellipsis: true,
      render: (h: string) => <Text code style={{ fontSize: 11 }}>{h.slice(0, 16)}...{h.slice(-8)}</Text>,
    },
    {
      title: '发布说明',
      dataIndex: 'release_notes',
      ellipsis: true,
      render: (v: string | null) => v || '-',
    },
    {
      title: '上传时间',
      dataIndex: 'created_at',
      width: 160,
      render: (t: string) => dayjs(t).format('YYYY-MM-DD HH:mm:ss'),
    },
    {
      title: '操作',
      width: 200,
      fixed: 'right',
      render: (_, rel) => (
        <Space>
          <Button
            size="small"
            icon={rel.is_latest ? <StarFilled /> : <StarOutlined />}
            onClick={() => toggleLatest(rel, !rel.is_latest)}
          >
            {rel.is_latest ? '取消最新' : '设为最新'}
          </Button>
          <Button
            size="small"
            onClick={() => { setTargetVersion(rel.version); window.scrollTo({ top: 0, behavior: 'smooth' }) }}
          >
            选为目标
          </Button>
          <Popconfirm title="删除此版本？" description="tgz 文件也会一起删除" onConfirm={() => removeRelease(rel)}>
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div>
      <Space align="center" style={{ marginBottom: 16 }}>
        <ThunderboltOutlined style={{ fontSize: 24, color: '#55a722' }} />
        <div>
          <Title level={2} style={{ margin: 0 }}>Agent 版本管理</Title>
          <Text type="secondary">多版本共存，按需推送。新版本下发后 Agent 会下载并安装，OpenClaw gateway 会自动重启加载。</Text>
        </div>
      </Space>

      {/* =========== 上半：下发面板 =========== */}
      <Card
        title={<Space><RocketOutlined />版本下发</Space>}
        extra={<Button icon={<ReloadOutlined />} onClick={refresh}>刷新</Button>}
        style={{ marginBottom: 16 }}
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message={<span>升级会中断当前 AI 任务</span>}
          description="新版本下发后 Agent 会下载并安装。OpenClaw gateway 在安装完成后会自动重启加载新版本（这是 OpenClaw 的设计行为，平台无法抑制）。正在运行的 AI 任务会被中断，建议避开业务高峰期，或先提示机器使用者。"
        />
        <div style={{ marginBottom: 16 }}>
          <div style={{ marginBottom: 8 }}><Text strong>① 选择机器范围</Text></div>
          <Radio.Group value={rolloutMode} onChange={e => setRolloutMode(e.target.value)} style={{ marginBottom: 8 }}>
            <Radio value="all">所有机器</Radio>
            <Radio value="select">指定机器</Radio>
          </Radio.Group>
          {rolloutMode === 'all' && (
            <div style={{ marginTop: 4 }}>
              <Space>
                <Switch checked={rolloutOnlyOnline} onChange={setRolloutOnlyOnline} />
                <Text>仅在线机器（最近 5 分钟有心跳）</Text>
              </Space>
              <div style={{ marginTop: 8 }}>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  当前在线 {pods.filter(p => p.status === 'active').length} 台 / 总 {pods.length} 台
                </Text>
              </div>
            </div>
          )}
          {rolloutMode === 'select' && (
            <MachineSelector
              machines={pods}
              value={rolloutTargetPods}
              onChange={setRolloutTargetPods}
              pageSize={8}
              height={300}
            />
          )}
        </div>
        <Row gutter={16} align="bottom">
          <Col span={16}>
            <div style={{ marginBottom: 8 }}><Text strong>② 选择目标版本</Text></div>
            <Select
              style={{ width: '100%' }}
              placeholder="选择要下发的版本"
              value={targetVersion}
              onChange={setTargetVersion}
              options={releases.map(r => ({
                value: r.version,
                label: r.is_latest ? `${r.version}（最新）` : r.version,
              }))}
            />
            {targetVersion && (() => {
              const rel = releases.find(r => r.version === targetVersion)
              return rel ? (
                <div style={{ marginTop: 8 }}>
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    {formatSize(rel.tgz_size)} · <Text code style={{ fontSize: 11 }}>{rel.sha256.slice(0, 16)}...</Text>
                  </Text>
                </div>
              ) : null
            })()}
          </Col>
          <Col span={8}>
            <div style={{ marginBottom: 8 }}><Text strong>③ 下发</Text></div>
            <Button
              type="primary"
              size="large"
              icon={<RocketOutlined />}
              block
              onClick={openConfirm}
              disabled={!targetVersion}
            >
              推送
            </Button>
          </Col>
        </Row>
      </Card>

      {/* =========== 下半：版本库 =========== */}
      <Card
        title={<Space>
          <span>版本库</span>
          <Tag>{releases.length} 个版本</Tag>
          {latestRelease && <Tag color="gold" icon={<StarFilled />}>最新：{latestRelease.version}</Tag>}
        </Space>}
        extra={
          <Button type="primary" icon={<CloudUploadOutlined />} onClick={() => setUploadOpen(true)}>
            上传新版本
          </Button>
        }
      >
        <Table
          rowKey="id"
          loading={loading}
          columns={columns}
          dataSource={releases}
          pagination={{ pageSize: 10 }}
          scroll={{ x: 1200 }}
        />
      </Card>

      {/* 上传 Modal */}
      <Modal
        title="上传新版本"
        open={uploadOpen}
        onOk={submitUpload}
        onCancel={() => setUploadOpen(false)}
        confirmLoading={uploading}
        okText="上传"
        width={600}
      >
        <Form form={uploadForm} layout="vertical" initialValues={{ set_latest: true }}>
          <Form.Item
            name="version"
            label="版本号"
            rules={[
              { required: true, message: '请输入版本号' },
              { pattern: /^\d+\.\d+\.\d+(-[\w.-]+)?$/, message: '必须是 semver 格式（如 1.1.0）' },
            ]}
          >
            <Input placeholder="例如：1.1.0 或 1.1.0-beta" />
          </Form.Item>
          <Form.Item name="release_notes" label="发布说明">
            <Input.TextArea rows={3} placeholder="本次更新内容..." />
          </Form.Item>
          <Form.Item label="tgz 文件" required>
            <Upload.Dragger
              accept=".tgz,.tar.gz"
              maxCount={1}
              beforeUpload={() => false}
              fileList={uploadFile ? [uploadFile] : []}
              onChange={info => {
                const file = info.fileList[0] || null
                setUploadFile(file)
              }}
              onRemove={() => { setUploadFile(null); return true }}
            >
              <p><CloudUploadOutlined style={{ fontSize: 36, color: '#55a722' }} /></p>
              <p>点击或拖拽 guard-client-x.y.z.tgz 到此处</p>
              <p className="ant-upload-hint" style={{ fontSize: 12 }}>上传后服务端会自动计算 SHA256</p>
            </Upload.Dragger>
          </Form.Item>
          <Form.Item name="set_latest" label="设为最新版本" valuePropName="checked" extra="设为最新后，新机器接入或未指定目标版本的机器会升级到此版本。">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>

      {/* 确认推送 Modal */}
      <Modal
        title="确认推送"
        open={confirmOpen}
        onOk={confirmRollout}
        onCancel={() => setConfirmOpen(false)}
        confirmLoading={rollingOut}
        okText="确认推送"
        width={520}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <div>
            <Text type="secondary">版本：</Text>
            <Text code strong>{targetVersion}</Text>
          </div>
          <div>
            <Text type="secondary">范围：</Text>
            {rolloutMode === 'all'
              ? <Text>所有机器{rolloutOnlyOnline ? '（仅在线）' : '（含离线）'}</Text>
              : <Text>{rolloutTargetPods.length} 台指定机器</Text>
            }
          </div>
          <Divider style={{ margin: '8px 0' }} />
          <Alert
            type="warning"
            showIcon
            message="确认后目标机器会在下一次 heartbeat 触发升级流程"
            description="升级安装完成后 OpenClaw 会自动重启 gateway，正在运行的 AI 任务会被中断。离线机器会在下次上线时执行。已经在新版本的机器会自动跳过。"
          />
        </Space>
      </Modal>
    </div>
  )
}

export default AgentReleases
