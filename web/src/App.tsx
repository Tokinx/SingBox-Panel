import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { useAuth } from './store'
import { parseServerId } from './serverNavigation'
import { DialogHost } from './ui/dialogs'
import { ToastHost } from './ui/feedback'
import { RouteErrorBoundary } from './components/RouteErrorBoundary'

// Each screen is loaded only when its route is visited. This keeps the login
// screen from downloading the much larger admin forms up front.
const AppLayout = lazy(() => import('./components/Layout'))
const Login = lazy(() => import('./features/auth/Login'))
const Servers = lazy(() => import('./features/admin/servers/Servers'))
const ServerDetail = lazy(() => import('./features/admin/servers/ServerDetail'))
const ExternalNodes = lazy(() => import('./features/admin/nodes/ExternalNodes'))
const RuleSets = lazy(() => import('./features/admin/servers/RuleSets'))
const ClashProfilesPage = lazy(() => import('./features/admin/clash/ClashProfilesPage'))
const ClashProfileDetailPage = lazy(() => import('./features/admin/clash/ClashProfileDetailPage'))
const Users = lazy(() => import('./features/admin/users/UsersPage'))
const UserDetail = lazy(() => import('./features/admin/users/UserDetail'))
const Settings = lazy(() => import('./features/admin/settings/Settings'))

function ServerSectionRedirect({ section }: { section?: string }) {
  const { search } = useLocation()
  const serverId = parseServerId(new URLSearchParams(search).get('server'))
  if (!serverId) return <Navigate to="/admin/servers" replace />
  return <Navigate to={`/admin/servers/${serverId}${section ? `/${section}` : ''}`} replace />
}

function Protected({ children }: { children: JSX.Element }) {
  const token = useAuth((s) => s.token)
  const user = useAuth((s) => s.user)
  if (!token || user?.role !== 'admin') return <Navigate to="/login" replace />
  return children
}

// Spinner renders an Apple-style 12-spoke throbber (pure CSS, no icon font).
function Spinner({ size }: { size?: 'lg' }) {
  return (
    <div className={`app-spinner${size === 'lg' ? ' lg' : ''}`} role="status" aria-label="加载中">
      {Array.from({ length: 12 }).map((_, i) => (
        <span
          key={i}
          style={{
            transform: `rotate(${i * 30}deg)`,
            animationDelay: `${(i - 12) / 12}s`,
          }}
        />
      ))}
    </div>
  )
}

function PageFallback() {
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '50vh', color: 'var(--console-faint)' }}>
      <Spinner size="lg" />
    </div>
  )
}

export default function App() {
  const location = useLocation()
  return (
    <>
      <DialogHost />
      <ToastHost />
      <RouteErrorBoundary resetKey={location.pathname}>
        <Suspense fallback={<PageFallback />}>
        <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          element={
            <Protected>
              <AppLayout />
            </Protected>
          }
        >
          <Route path="/" element={<Navigate to="/admin/servers" replace />} />
          <Route path="/dashboard" element={<Navigate to="/admin/servers" replace />} />
          <Route path="/admin/overview" element={<Navigate to="/admin/servers" replace />} />
          <Route path="/admin/servers" element={<Servers />} />
          <Route path="/admin/servers/:id/:section?" element={<ServerDetail />} />
          <Route path="/admin/rulesets" element={<RuleSets />} />
          <Route path="/admin/clash-configs" element={<ClashProfilesPage />} />
          <Route path="/admin/clash-configs/new" element={<ClashProfileDetailPage />} />
          <Route path="/admin/clash-configs/:id" element={<ClashProfileDetailPage />} />
          <Route path="/admin/templates" element={<Navigate to="/admin/clash-configs" replace />} />
          <Route path="/admin/traffic" element={<ServerSectionRedirect />} />
          <Route path="/admin/users" element={<Users />} />
          <Route path="/admin/users/:id" element={<UserDetail />} />
          <Route path="/admin/logs" element={<ServerSectionRedirect section="logs" />} />
          <Route path="/admin/external-nodes" element={<ExternalNodes />} />
          <Route path="/admin/settings" element={<Settings />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        </Suspense>
      </RouteErrorBoundary>
    </>
  )
}
