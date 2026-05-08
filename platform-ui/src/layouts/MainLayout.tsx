import { Layout, Menu } from 'antd'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { DesktopOutlined, FileTextOutlined, SafetyCertificateOutlined, ApiOutlined, ThunderboltOutlined, AppstoreOutlined } from '@ant-design/icons'

const { Header, Content, Sider } = Layout

const MainLayout = () => {
  const navigate = useNavigate()
  const location = useLocation()
  const selectedKey = location.pathname.split('/').filter(Boolean)[0] || 'machine-management'

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider>
        <div style={{ height: 32, margin: 16, color: '#fff', fontSize: 18, fontWeight: 'bold' }}>
          Openclaw
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          onClick={({ key }) => navigate(`/${key}`)}
          items={[
            { key: 'machine-management', icon: <DesktopOutlined />, label: '机器管理' },
            { key: 'runtime-audit-log', icon: <FileTextOutlined />, label: '运行时安全审计日志' },
            { key: 'guard-rules', icon: <SafetyCertificateOutlined />, label: '规则管理' },
            { key: 'policies', icon: <AppstoreOutlined />, label: '策略管理' },
            { key: 'agent-onboarding', icon: <ApiOutlined />, label: 'Agent 接入' },
            { key: 'agent-releases', icon: <ThunderboltOutlined />, label: 'Agent 版本管理' },
          ]}
        />
      </Sider>
      <Layout>
        <Header style={{ background: '#161b22', padding: '0 24px', borderBottom: '1px solid #30363d' }}>
          <h1 style={{ margin: 0, color: 'rgba(230, 237, 243, 0.9)', fontSize: 18 }}>Openclaw 安全监控平台</h1>
        </Header>
        <Content style={{ margin: '24px 16px', padding: 24, background: '#1c2333', borderRadius: 8 }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  )
}

export default MainLayout
