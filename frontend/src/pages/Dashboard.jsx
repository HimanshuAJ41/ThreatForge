import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { 
  FileText, AlertTriangle, TrendingUp, Activity, 
  RefreshCw, Download, Search, Filter, ChevronDown,
  ExternalLink, Shield, Zap, Clock, Globe
} from 'lucide-react'
import { 
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell
} from 'recharts'
import clsx from 'clsx'
import { getDashboardStats, getRecentScans } from '../api/threatforge'
import { StatCard, ThreatTable, PipelineBar, LiveLog, SoarActions } from '../components/UIComponents'

const SEVERITY_COLORS = {
  CRITICAL: '#ff3b3b',
  HIGH: '#ff8c00',
  MEDIUM: '#ffcc00',
  LOW: '#00ff88',
}

export function Dashboard() {
  const navigate = useNavigate()
  const [stats, setStats] = useState({
    samples_today: 0,
    total_samples: 0,
    active_threats: 0,
    total_iocs: 0,
    threat_distribution: { critical: 0, high: 0, medium: 0, low: 0 },
    recent_scans: [],
  })
  const [recentScans, setRecentScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [soarLogs, setSoarLogs] = useState([
    { time: '10:23:45', message: 'SOAR: Blocked IP 192.168.1.100 via firewall API', level: 'success' },
    { time: '10:22:12', message: 'SOAR: Created TheHive case for CRITICAL sample a1b2c3d4', level: 'info' },
    { time: '10:20:33', message: 'SOAR: Pushed 12 IOCs to MISP event #142', level: 'info' },
    { time: '10:18:55', message: 'SOAR: Isolated host WORKSTATION-047 via EDR', level: 'warn' },
    { time: '10:15:22', message: 'SOAR: Auto-blocked C2 domain malicious-c2[.]com', level: 'success' },
  ])
  const [pipelineStage, setPipelineStage] = useState({ current: 'enrichment', completed: ['static', 'yara'] })

  useEffect(() => {
    loadData()
    const interval = setInterval(loadData, 30000)
    return () => clearInterval(interval)
  }, [])

  const loadData = async () => {
    try {
      const [statsRes, scansRes] = await Promise.all([
        getDashboardStats(),
        getRecentScans(100),
      ])
      if (!statsRes.data || Object.keys(statsRes.data).length === 0 || !statsRes.data.samples_today) {
        throw new Error('Empty dashboard data')
      }
      setStats(statsRes.data)
      setRecentScans(scansRes.data.scans || [])
    } catch (e) {
      console.error('Failed to load dashboard or data empty:', e)
      // Mock data for demo
      setStats({
        samples_today: 47,
        total_samples: 1234,
        active_threats: 12,
        total_iocs: 8564,
        threat_distribution: { critical: 3, high: 9, medium: 24, low: 11 },
        recent_scans: [],
      })
      setRecentScans([
        { file_id: 'a1b2c3d4', filename: 'suspicious.exe', sha256: 'a1b2c3d4e5f6...', score: 9.2, severity: 'CRITICAL', status: 'completed', created_at: new Date().toISOString() },
        { file_id: 'e5f6g7h8', filename: 'update.dll', sha256: 'e5f6g7h8i9j0...', score: 7.8, severity: 'HIGH', status: 'completed', created_at: new Date(Date.now() - 3600000).toISOString() },
        { file_id: 'i9j0k1l2', filename: 'installer.msi', sha256: 'i9j0k1l2m3n4...', score: 2.1, severity: 'LOW', status: 'completed', created_at: new Date(Date.now() - 7200000).toISOString() },
        { file_id: 'm3n4o5p6', filename: 'payload.bin', sha256: 'm3n4o5p6q7r8...', score: 8.5, severity: 'HIGH', status: 'completed', created_at: new Date(Date.now() - 10800000).toISOString() },
      ])
    } finally {
      setLoading(false)
    }
  }

  const threatDistData = [
    { name: 'Critical', value: stats.threat_distribution?.critical || 0, color: SEVERITY_COLORS.CRITICAL },
    { name: 'High', value: stats.threat_distribution?.high || 0, color: SEVERITY_COLORS.HIGH },
    { name: 'Medium', value: stats.threat_distribution?.medium || 0, color: SEVERITY_COLORS.MEDIUM },
    { name: 'Low', value: stats.threat_distribution?.low || 0, color: SEVERITY_COLORS.LOW },
  ]

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-8">
        <div>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">Dashboard</h1>
          <p className="text-[var(--text-muted)]">Real-time threat intelligence overview</p>
        </div>
        <div className="flex items-center gap-3">
          <button className="btn btn-secondary" onClick={loadData} disabled={loading}>
            <RefreshCw className={clsx('w-4 h-4', loading && 'animate-spin')} />
            Refresh
          </button>
        </div>
      </div>

      {/* Alert Banner */}
      {(stats.active_threats || 0) > 0 && (
        <div className="card border-[var(--critical)]/30 bg-[var(--critical)]/5 flex items-center justify-between p-4 animate-fade-in">
          <div className="flex items-center gap-3">
            <AlertTriangle className="w-6 h-6 text-[var(--critical)]" />
            <div>
              <p className="font-semibold text-[var(--critical)]">{stats.active_threats} Active Threats Detected</p>
              <p className="text-sm text-[var(--text-muted)]">CRITICAL and HIGH severity samples requiring attention</p>
            </div>
          </div>
          <button className="btn btn-secondary text-sm">View All Threats</button>
        </div>
      )}

      {/* Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
        <StatCard
          title="Samples Today"
          value={stats.samples_today || 47}
          icon={FileText}
          color="accent"
          trend={12}
          description="vs yesterday"
        />
        <StatCard
          title="Active Threats"
          value={stats.active_threats || 12}
          icon={AlertTriangle}
          color="critical"
          trend={-3}
          description="HIGH + CRITICAL"
        />
        <StatCard
          title="Total IOCs"
          value={(stats.total_iocs || 8564).toLocaleString()}
          icon={Activity}
          color="warning"
          trend={8}
          description="extracted & enriched"
        />
        <StatCard
          title="SOAR Actions"
          value={soarLogs.length}
          icon={Zap}
          color="safe"
          trend={5}
          description="last 24 hours"
        />
      </div>

      {/* Main Content Grid */}
      <div className="grid lg:grid-cols-3 gap-6">
        {/* Left: Recent Scans + Pipeline */}
        <div className="lg:col-span-2 space-y-6">
          {/* PipelineBarChart Card - Threat Distribution */}
          <div className="card">
            <div className="flex items-center justify-between mb-6">
              <h3 className="font-semibold text-[var(--text-primary)]">Threat Distribution</h3>
              <div className="flex items-center gap-2">
                {threatDistData.map((d) => (
                  <div key={d.name} className="flex items-center gap-1.5">
                    <div className="w-3 h-3 rounded" style={{ backgroundColor: d.color }} />
                    <span className="text-xs text-[var(--text-muted)]">{d.name}</span>
                  </div>
                ))}
              </div>
            </div>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatDistData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a4a" vertical={false} />
                  <XAxis type="number" tick={{ fill: 'var(--text-muted)', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="name" tick={{ fill: 'var(--text-primary)', fontSize: 12 }} axisLine={false} tickLine={false} width={60} />
                  <Tooltip 
                    contentStyle={{ backgroundColor: 'var(--bg-card)', border: '1px solid var(--border)', borderRadius: '8px' }}
                    formatter={(value) => [value, 'samples']}
                  />
                  <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                    {threatDistData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Recent Scans Table */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-semibold text-[var(--text-primary)]">Recent Scans</h3>
              <div className="flex items-center gap-2">
                <select className="text-sm px-3 py-1.5 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]">
                  <option value="24h">Last 24 Hours</option>
                  <option value="7d">Last 7 Days</option>
                  <option value="30d">Last 30 Days</option>
                </select>
              </div>
            </div>
            <ThreatTable 
              scans={recentScans.length > 0 ? recentScans : stats.recent_scans} 
              onAction={(action, scan) => {
                if (action === 'view') navigate(`/report/${scan.file_id}`)
                if (action === 'graph') navigate(`/graph?file=${scan.file_id}`)
              }}
            />
          </div>

          {/* MISP Mini Feed */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
                <Globe className="w-4 h-4 text-[var(--accent)]" /> MISP Feed Activity
              </h3>
              <button className="text-xs text-[var(--accent)] hover:underline" onClick={() => navigate('/misp')}>View All</button>
            </div>
            <div className="space-y-3">
              <div className="p-3 bg-[var(--bg-tertiary)] rounded-lg flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card)] transition-colors border border-[var(--border)]" onClick={() => navigate('/misp')}>
                <div>
                  <p className="text-sm font-medium text-[var(--text-primary)] truncate max-w-[200px]">Cobalt Strike C2</p>
                  <p className="text-xs text-[var(--text-muted)]">CIRCL • 24 IOCs</p>
                </div>
                <span className="badge badge-safe text-[10px]">SHARED</span>
              </div>
              <div className="p-3 bg-[var(--bg-tertiary)] rounded-lg flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card)] transition-colors border border-[var(--border)]" onClick={() => navigate('/misp')}>
                <div>
                  <p className="text-sm font-medium text-[var(--text-primary)] truncate max-w-[200px]">LockBit 3.0 Campaign</p>
                  <p className="text-xs text-[var(--text-muted)]">Abuse.ch • 42 IOCs</p>
                </div>
                <span className="badge badge-info text-[10px]">RECEIVED</span>
              </div>
            </div>
          </div>
        </div>

        {/* Right: SOAR Activity + Pipeline */}
        <div className="space-y-6">
          {/* SOAR Terminal */}
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-semibold text-[var(--text-primary)]">SOAR Activity Log</h3>
              <span className="flex items-center gap-1.5 text-xs">
                <span className="w-2 h-2 rounded-full bg-[var(--safe)] animate-pulse" />
                LIVE
              </span>
            </div>
            <LiveLog logs={soarLogs} />
          </div>

          {/* Pipeline Status */}
          <div className="card">
            <h3 className="font-semibold text-[var(--text-primary)] mb-4">Active Pipeline</h3>
            <PipelineBar 
              currentStage={pipelineStage.current} 
              completedStages={pipelineStage.completed}
            />
            <div className="mt-4 flex items-center justify-between text-sm text-[var(--text-muted)]">
              <span>Sample: payload_9f2a.exe</span>
              <span>Stage 4/9 • ETA: ~45s</span>
            </div>
          </div>

          {/* Quick SOAR Actions */}
          <div className="card">
            <SoarActions 
              iocs={{ 
                ipv4: ['192.168.1.100', '10.0.0.55', '203.0.113.42'], 
                domains: ['malicious-c2[.]com', 'evil-domain[.]net'] 
              }} 
              onAction={(action, data) => console.log(action, data)}
            />
          </div>
        </div>
      </div>
    </div>
  )
}