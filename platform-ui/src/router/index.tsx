import { lazy, Suspense } from 'react'
import { createBrowserRouter, Navigate } from 'react-router-dom'
import { Spin } from 'antd'
import MainLayout from '@/layouts/MainLayout'

const LoadingFallback = () => (
  <div style={{
    display: 'flex',
    justifyContent: 'center',
    alignItems: 'center',
    height: '100vh',
    background: '#0d1117'
  }}>
    <Spin size="large" tip="加载中..." />
  </div>
)

const AuditLog = lazy(() => import('@/pages/AuditLog'))
const MachineManagement = lazy(() => import('@/pages/MachineManagement'))
const GuardRules = lazy(() => import('@/pages/GuardRules'))
const Policies = lazy(() => import('@/pages/Policies'))
const AgentOnboarding = lazy(() => import('@/pages/AgentOnboarding'))
const AgentReleases = lazy(() => import('@/pages/AgentReleases'))
const NotFound = lazy(() => import('@/pages/NotFound'))

const router = createBrowserRouter([
  {
    path: '/',
    element: <MainLayout />,
    children: [
      {
        index: true,
        element: <Navigate to="/machine-management" replace />,
      },
      {
        path: 'dashboard',
        element: <Navigate to="/machine-management" replace />,
      },
      {
        path: 'runtime-audit-log',
        element: (
          <Suspense fallback={<LoadingFallback />}>
            <AuditLog />
          </Suspense>
        ),
      },
      {
        path: 'guard-rules',
        element: (
          <Suspense fallback={<LoadingFallback />}>
            <GuardRules />
          </Suspense>
        ),
      },
      {
        path: 'agent-onboarding',
        element: (
          <Suspense fallback={<LoadingFallback />}>
            <AgentOnboarding />
          </Suspense>
        ),
      },
      {
        path: 'agent-releases',
        element: (
          <Suspense fallback={<LoadingFallback />}>
            <AgentReleases />
          </Suspense>
        ),
      },
      {
        path: 'pod-management',
        element: <Navigate to="/machine-management" replace />,
      },
      {
        path: 'machine-management',
        element: (
          <Suspense fallback={<LoadingFallback />}>
            <MachineManagement />
          </Suspense>
        ),
      },
      {
        path: 'policies',
        element: (
          <Suspense fallback={<LoadingFallback />}>
            <Policies />
          </Suspense>
        ),
      },
    ],
  },
  {
    path: '*',
    element: (
      <Suspense fallback={<LoadingFallback />}>
        <NotFound />
      </Suspense>
    ),
  },
], {
  basename: '/web'
})

export default router
