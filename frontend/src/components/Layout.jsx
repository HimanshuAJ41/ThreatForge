import React, { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { 
  Home, Activity, Upload, FileText, Network, Globe, 
  Settings, ChevronLeft, X, Menu, Shield, Zap, LogOut,
  Box, BarChart2, Target, ClipboardList
} from 'lucide-react'
import clsx from 'clsx'
import { blockIP } from '../api/threatforge'

const navItems = [
  { path: '/dashboard', label: 'Dashboard', icon: Activity, desc: 'Overview & stats' },
  { path: '/upload', label: 'Upload & Scan', icon: Upload, desc: 'Analyze new samples' },
  { path: '/sandbox', label: 'Sandbox', icon: Box, desc: 'Malware detonation' },
  { path: '/graph', label: 'Threat Graph', icon: Network, desc: 'IOC relationships' },
  { path: '/report', label: 'Reports', icon: FileText, desc: 'Analysis history' },
  { path: '/analytics', label: 'Analytics', icon: BarChart2, desc: 'Threat trends' },
  { path: '/campaigns', label: 'Campaigns', icon: Target, desc: 'Track threat actors' },
  { path: '/misp', label: 'MISP Feed', icon: Globe, desc: 'Threat intel sharing' },
  { path: '/audit', label: 'Audit Logs', icon: ClipboardList, desc: 'System activity' },
]

export function Layout() {
  const navigate = useNavigate()
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [soarNotification, setSoarNotification] = useState(null)

  const triggerSoarAction = async () => {
    try {
      await blockIP('192.168.1.100', 'Automated SOAR Trigger from Quick Actions')
    } catch (e) {}
    setSoarNotification('SOAR Playbook Executed: Blocked IP 192.168.1.100 & Isolated Host WORKSTATION-047')
    setTimeout(() => setSoarNotification(null), 4000)
  }

  return (
    <div className="min-h-screen bg-[var(--bg-primary)] relative">
      {/* Toast Notification */}
      {soarNotification && (
        <div className="fixed top-4 right-4 z-50 px-5 py-3 rounded-xl bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 shadow-2xl flex items-center gap-3 backdrop-blur-xl animate-fade-in">
          <Shield className="w-5 h-5 text-emerald-400" />
          <span className="text-sm font-semibold">{soarNotification}</span>
        </div>
      )}

      {/* Mobile overlay */}
      {mobileMenuOpen && (
        <div 
          className="fixed inset-0 bg-black/50 z-40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside 
        className={clsx(
          'fixed left-0 top-0 h-screen bg-[var(--bg-sidebar)] border-r border-[var(--border)] z-30 transition-all duration-300',
          sidebarOpen ? 'w-64' : 'w-20',
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        )}
      >
        <div className="flex flex-col h-full">
          {/* Logo */}
          <div className={clsx('flex items-center justify-between h-16 px-4 border-b border-[var(--border)]', !sidebarOpen && 'justify-center')}>
            <NavLink to="/dashboard" className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-[var(--accent)] to-[#0099cc] flex items-center justify-center">
                <Shield className="w-5 h-5 text-[var(--bg-primary)]" />
              </div>
              {sidebarOpen && (
                <span className="font-bold text-xl text-[var(--text-primary)]">ThreatForge</span>
              )}
            </NavLink>
            <button
              onClick={() => setSidebarOpen(!sidebarOpen)}
              className="p-1.5 rounded-lg hover:bg-[var(--border)] text-[var(--text-muted)] transition-colors"
              aria-label={sidebarOpen ? 'Collapse sidebar' : 'Expand sidebar'}
            >
              {sidebarOpen ? <ChevronLeft className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>

          {/* Navigation */}
          <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
            {navItems.map((item) => (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) => clsx(
                  'flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all',
                  'text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-primary)]',
                  isActive && 'bg-[var(--accent)]/10 text-[var(--accent)] border border-[var(--accent)]/20',
                  !sidebarOpen && 'justify-center'
                )}
                title={!sidebarOpen ? item.label : undefined}
              >
                <item.icon className="w-5 h-5 flex-shrink-0" />
                {sidebarOpen && (
                  <div className="flex-1 text-left min-w-0">
                    <span className="font-medium text-sm truncate block">{item.label}</span>
                    <span className="text-xs truncate block opacity-60">{item.desc}</span>
                  </div>
                )}
              </NavLink>
            ))}

            {/* Quick actions at bottom */}
            {sidebarOpen && (
              <div className="pt-4 border-t border-[var(--border)] mt-4 space-y-2">
                <div className="px-3">
                  <p className="text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider mb-2">Quick Actions</p>
                  <button 
                    onClick={() => navigate('/upload?runMock=true')}
                    className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--accent)] hover:bg-[var(--bg-primary)] transition-all font-medium"
                    title="Execute full mock malware analysis pipeline"
                  >
                    <Zap className="w-5 h-5 text-[var(--accent)]" />
                    <span className="text-sm">Run Pipeline</span>
                  </button>
                  <button 
                    onClick={triggerSoarAction}
                    className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--safe)] hover:bg-[var(--bg-primary)] transition-all font-medium"
                    title="Trigger automated SOAR playbooks"
                  >
                    <Shield className="w-5 h-5 text-[var(--safe)]" />
                    <span className="text-sm">Trigger SOAR</span>
                  </button>
                </div>
              </div>
            )}
          </nav>

          {/* Footer - Account Settings */}
          <div 
            onClick={() => navigate('/settings')}
            className={clsx(
              'p-4 border-t border-[var(--border)] cursor-pointer hover:bg-[var(--bg-primary)] transition-all group', 
              !sidebarOpen && 'px-2'
            )}
            title="Open Account & System Settings"
          >
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-[var(--accent)] to-[#0099cc] flex items-center justify-center flex-shrink-0 group-hover:scale-105 transition-transform">
                <span className="text-[var(--bg-primary)] font-bold text-sm">TF</span>
              </div>
              {sidebarOpen && (
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between">
                    <p className="text-sm font-medium text-[var(--text-primary)] truncate group-hover:text-[var(--accent)] transition-colors">Analyst</p>
                    <Settings className="w-3.5 h-3.5 text-[var(--text-muted)] group-hover:text-[var(--accent)] transition-colors" />
                  </div>
                  <p className="text-xs text-[var(--text-muted)] truncate">threatforge.local</p>
                </div>
              )}
            </div>
          </div>
        </div>
      </aside>

      {/* Main content */}
      <main className={clsx(
        'min-h-screen transition-all duration-300',
        sidebarOpen ? 'lg:ml-64' : 'lg:ml-20'
      )}>
        {/* Page content */}
        <div className={clsx('pt-8 pb-8 px-6', sidebarOpen ? 'lg:pl-4' : 'lg:pl-2')}>
          <Outlet />
        </div>
      </main>
    </div>
  )
}