import React, { useState, useEffect } from 'react'
import { 
  Send, Download, Upload, Filter, Search, Globe, 
  Shield, Hash, Link2, AlertTriangle, CheckCircle,
  X, ChevronDown, ChevronUp, Plus, Trash2, Edit,
  MapPin, Zap, Clock, RotateCw
} from 'lucide-react'
import clsx from 'clsx'
import { shareToMISP, getMISPFeed } from '../api/threatforge'
import { StatCard } from '../components/UIComponents'

const TLP_COLORS = {
  RED: 'bg-red-500',
  AMBER: 'bg-amber-500',
  GREEN: 'bg-green-500',
  WHITE: 'bg-gray-500',
}

const IOC_TYPE_ICONS = {
  ip: Globe,
  domain: Link2,
  hash: Hash,
  url: Globe,
  email: Mail,
}

function Mail({ className, ...props }) {
  return <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" {...props}><rect x="2" y="4" width="20" height="16" rx="2" /><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" /></svg>
}

export function MISP() {
  const [feed, setFeed] = useState({ events: [], stats: { shared: 0, orgs: 0, feeds: 0 } })
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')
  const [showPublish, setShowPublish] = useState(false)
  const [publishForm, setPublishForm] = useState({ type: 'ip', value: '', level: 'high', tlp: 'GREEN', tags: '', comment: '' })
  const [bulkIOCs, setBulkIOCs] = useState('')

  useEffect(() => {
    loadFeed()
  }, [])

  const loadFeed = async () => {
    try {
      const res = await getMISPFeed()
      setFeed(res.data)
    } catch (e) {
      // Mock data
      setFeed({
        events: [
          { id: 'evt-1', info: 'Cobalt Strike C2 Infrastructure', date: '2024-01-15', org: 'CIRCL', iocs: 24, status: 'SHARED' },
          { id: 'evt-2', info: 'Ransomware Campaign - LockBit 3.0', date: '2024-01-14', org: 'Abuse.ch', iocs: 42, status: 'RECEIVED' },
          { id: 'evt-3', info: 'Phishing Kit - Microsoft 365', date: '2024-01-13', org: 'AlienVault', iocs: 18, status: 'SHARED' },
          { id: 'evt-4', info: 'APT29 Infrastructure', date: '2024-01-12', org: 'CIRCL', iocs: 56, status: 'RECEIVED' },
          { id: 'evt-5', info: 'Emotet C2 Servers', date: '2024-01-11', org: 'Abuse.ch', iocs: 31, status: 'SHARED' },
        ],
        stats: { shared: 171, orgs: 12, feeds: 4 },
      })
    } finally {
      setLoading(false)
    }
  }

  const handlePublish = async (e) => {
    e.preventDefault()
    try {
      const iocs = [{ type: publishForm.type, value: publishForm.value, comment: publishForm.comment }]
      await shareToMISP(iocs, `ThreatForge: ${publishForm.type.toUpperCase()} IOC`, publishForm.tlp)
      alert('IOC shared to MISP (simulated)')
      setShowPublish(false)
      setPublishForm({ type: 'ip', value: '', level: 'high', tlp: 'GREEN', tags: '', comment: '' })
    } catch (err) {
      alert(`Failed to share: ${err.message}`)
    }
  }

  const handleBulkPublish = async () => {
    const lines = bulkIOCs.trim().split('\n').filter(l => l.trim())
    if (!lines.length) return
    
    const iocs = lines.map(line => {
      const [type, value] = line.split(':').map(s => s.trim())
      return { type, value }
    })
    
    try {
      await shareToMISP(iocs, 'ThreatForge Bulk Import', 'GREEN')
      alert(`${iocs.length} IOCs shared to MISP (simulated)`)
      setBulkIOCs('')
    } catch (err) {
      alert(`Failed: ${err.message}`)
    }
  }

  const filteredEvents = feed.events.filter(e => 
    filter === 'all' || e.status === filter
  )

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">MISP Threat Intelligence</h1>
          <p className="text-[var(--text-muted)]">Share and receive IOCs with the global threat intel community</p>
        </div>
        <div className="flex gap-2">
          <button className="btn btn-primary" onClick={() => setShowPublish(true)}>
            <Send className="w-4 h-4" /> Publish IOC
          </button>
          <button className="btn btn-secondary" onClick={loadFeed} disabled={loading}>
            <RotateCw className={clsx('w-4 h-4', loading && 'animate-spin')} />
            Refresh
          </button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-4">
        <StatCard title="IOCs Shared" value={feed.stats?.shared || 171} icon={Send} color="accent" trend={12} />
        <StatCard title="Contributing Orgs" value={feed.stats?.orgs || 12} icon={Shield} color="safe" trend={2} />
        <StatCard title="Active Feeds" value={feed.stats?.feeds || 4} icon={Globe} color="warning" />
        <StatCard title="Sync Status" value="OK" icon={CheckCircle} color="safe" description="Last sync: 2 min ago" />
      </div>

      {/* Publish Modal */}
      {showPublish && (
        <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="card w-full max-w-md animate-fade-in" style={{ animationDelay: '100ms' }}>
            <div className="flex items-center justify-between mb-6">
              <h2 className="text-xl font-bold text-[var(--text-primary)]">Publish IOC to MISP</h2>
              <button onClick={() => setShowPublish(false)} className="p-1 rounded hover:bg-[var(--border)]">
                <X className="w-5 h-5 text-[var(--text-muted)]" />
              </button>
            </div>
            <form onSubmit={handlePublish} className="space-y-4">
              <div>
                <label className="text-sm font-medium text-[var(--text-muted)] block mb-2">IOC Type</label>
                <select value={publishForm.type} onChange={e => setPublishForm({...publishForm, type: e.target.value})} className="w-full px-3 py-2 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]">
                  <option value="ip">IP Address</option>
                  <option value="domain">Domain</option>
                  <option value="url">URL</option>
                  <option value="hash">Hash (MD5/SHA256)</option>
                  <option value="email">Email</option>
                </select>
              </div>
              <div>
                <label className="text-sm font-medium text-[var(--text-muted)] block mb-2">Value</label>
                <input 
                  type="text" 
                  value={publishForm.value} 
                  onChange={e => setPublishForm({...publishForm, value: e.target.value})}
                  placeholder={publishForm.type === 'ip' ? '192.168.1.1' : publishForm.type === 'domain' ? 'evil[.]com' : 'sha256...'}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)] font-mono"
                  required
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-sm font-medium text-[var(--text-muted)] block mb-2">Threat Level</label>
                  <select value={publishForm.level} onChange={e => setPublishForm({...publishForm, level: e.target.value})} className="w-full px-3 py-2 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]">
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="text-sm font-medium text-[var(--text-muted)] block mb-2">TLP</label>
                  <select value={publishForm.tlp} onChange={e => setPublishForm({...publishForm, tlp: e.target.value})} className="w-full px-3 py-2 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]">
                    <option value="RED">RED</option>
                    <option value="AMBER">AMBER</option>
                    <option value="GREEN">GREEN</option>
                    <option value="WHITE">WHITE</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="text-sm font-medium text-[var(--text-muted)] block mb-2">Tags (comma-separated)</label>
                <input 
                  type="text" 
                  value={publishForm.tags} 
                  onChange={e => setPublishForm({...publishForm, tags: e.target.value})}
                  placeholder="cobalt_strike, c2, apt29"
                  className="w-full px-3 py-2 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]"
                />
              </div>
              <div>
                <label className="text-sm font-medium text-[var(--text-muted)] block mb-2">Comment</label>
                <textarea 
                  value={publishForm.comment} 
                  onChange={e => setPublishForm({...publishForm, comment: e.target.value})}
                  rows={3}
                  className="w-full px-3 py-2 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]"
                />
              </div>
              <div className="flex gap-2 pt-2">
                <button type="button" onClick={() => setShowPublish(false)} className="btn btn-secondary flex-1">Cancel</button>
                <button type="submit" className="btn btn-primary flex-1"><Send className="w-4 h-4" /> Publish</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="grid lg:grid-cols-3 gap-6">
        {/* Left: Feed Table */}
        <div className="lg:col-span-2">
          <div className="card">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-semibold text-[var(--text-primary)]">Live MISP Feed</h3>
              <select value={filter} onChange={e => setFilter(e.target.value)} className="px-3 py-1.5 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)] text-sm">
                <option value="all">All Events</option>
                <option value="SHARED">Shared by Us</option>
                <option value="RECEIVED">Received</option>
              </select>
            </div>

            {loading ? (
              <div className="h-96 flex items-center justify-center">
                <div className="loading-spinner w-8 h-8 border-3" />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className="border-b border-[var(--border)]">
                      <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Event</th>
                      <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Org</th>
                      <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Date</th>
                      <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">IOCs</th>
                      <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]/50">
                    {filteredEvents.map((event, i) => (
                      <tr key={event.id} className="hover:bg-[var(--bg-tertiary)] transition-colors cursor-pointer">
                        <td className="px-4 py-3">
                          <p className="font-medium text-[var(--text-primary)] truncate max-w-xs">{event.info}</p>
                          <p className="text-xs text-[var(--text-muted)] font-mono">{event.id}</p>
                        </td>
                        <td className="px-4 py-3 text-sm text-[var(--text-primary)]">{event.org}</td>
                        <td className="px-4 py-3 text-sm text-[var(--text-muted)]">{event.date}</td>
                        <td className="px-4 py-3">
                          <span className="badge badge-info">{event.iocs} indicators</span>
                        </td>
                        <td className="px-4 py-3">
                          <span className={clsx('badge px-2 py-1',
                            event.status === 'SHARED' ? 'badge-safe' : 'badge-info'
                          )}>
                            {event.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Bulk Import */}
          <div className="card mt-4">
            <h3 className="font-semibold text-[var(--text-primary)] mb-4 flex items-center gap-2">
              <Upload className="w-5 h-5 text-[var(--accent)]" />
              Bulk IOC Import
            </h3>
            <textarea 
              value={bulkIOCs}
              onChange={e => setBulkIOCs(e.target.value)}
              placeholder="ip:192.168.1.100&#10;domain:evil[.]com&#10;hash:a1b2c3d4...&#10;url:http://malicious[.]com/payload"
              rows={4}
              className="w-full px-4 py-3 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)] font-mono text-sm mb-3"
            />
            <div className="flex gap-2">
              <button onClick={handleBulkPublish} className="btn btn-primary" disabled={!bulkIOCs.trim()}>
                <Upload className="w-4 h-4" /> Import & Share
              </button>
              <button className="btn btn-secondary" onClick={() => setBulkIOCs('')}>
                <X className="w-4 h-4" /> Clear
              </button>
            </div>
          </div>
        </div>

        {/* Right: World Map + Feed Sources */}
        <div className="space-y-6">
          {/* World Map */}
          <div className="card">
            <h3 className="font-semibold text-[var(--text-primary)] mb-4 flex items-center gap-2">
              <Globe className="w-5 h-5 text-[var(--accent)]" />
              Threat Origins
            </h3>
            <div className="h-64 bg-[var(--bg-tertiary)] rounded-lg border border-[var(--border)] relative overflow-hidden">
              {/* Simple world map visualization */}
              <svg viewBox="0 0 400 200" className="w-full h-full" style={{ transform: 'scale(1.2)', transformOrigin: 'center' }}>
                <rect width="400" height="200" fill="var(--bg-tertiary)" />
                {/* Simplified continents */}
                <path d="M50,60 Q80,50 100,60 Q120,80 100,100 Q70,110 50,90 Z" fill="#1e2a4a" stroke="#1e2a4a" />
                <path d="M150,40 Q180,35 210,45 Q220,65 200,85 Q170,90 150,70 Z" fill="#1e2a4a" stroke="#1e2a4a" />
                <path d="M250,70 Q280,60 310,75 Q300,95 270,105 Q240,95 250,85 Z" fill="#1e2a4a" stroke="#1e2a4a" />
                <path d="M180,110 Q200,100 230,110 Q220,130 190,135 Q160,125 180,115 Z" fill="#1e2a4a" stroke="#1e2a4a" />
                
                {/* Threat markers */}
                {[
                  { x: 280, y: 55, color: '#ff3b3b', label: 'CN' },
                  { x: 180, y: 50, color: '#ff8c00', label: 'US' },
                  { x: 100, y: 55, color: '#ff8c00', label: 'RU' },
                  { x: 80, y: 70, color: '#ffcc00', label: 'BR' },
                  { x: 160, y: 80, color: '#ff3b3b', label: 'DE' },
                  { x: 300, y: 90, color: '#ff3b3b', label: 'KR' },
                ].map((threat, i) => (
                  <g key={i}>
                    <circle 
                      cx={threat.x} 
                      cy={threat.y} 
                      r={8} 
                      fill={threat.color} 
                      opacity={0.8}
                      className="animate-pulse"
                    />
                    <text 
                      x={threat.x} 
                      y={threat.y - 12} 
                      textAnchor="middle"
                      fontSize="8"
                      fill="var(--text-muted)"
                      fontWeight="bold"
                    >
                      {threat.label}
                    </text>
                  </g>
                ))}
              </svg>
              
              <div className="absolute bottom-3 left-3 right-3">
                <div className="flex flex-wrap gap-2 justify-center">
                  <span className="flex items-center gap-1 text-xs text-[var(--text-muted)]">
                    <span className="w-2 h-2 rounded-full bg-[var(--critical)]" /> Critical
                  </span>
                  <span className="flex items-center gap-1 text-xs text-[var(--text-muted)]">
                    <span className="w-2 h-2 rounded-full bg-[var(--warning)]" /> High
                  </span>
                  <span className="flex items-center gap-1 text-xs text-[var(--text-muted)]">
                    <span className="w-2 h-2 rounded-full bg-[var(--warning)]" /> Medium
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Feed Sources */}
          <div className="card">
            <h3 className="font-semibold text-[var(--text-primary)] mb-4">Feed Sources</h3>
            <div className="space-y-3">
              {[
                { name: 'CIRCL', events: 124, iocs: 3421, status: 'active', desc: 'Computer Incident Response Center Luxembourg' },
                { name: 'Abuse.ch', events: 89, iocs: 2156, status: 'active', desc: 'Swiss abuse.ch malware tracking' },
                { name: 'AlienVault OTX', events: 67, iocs: 1890, status: 'active', desc: 'Open Threat Exchange by AT&T' },
                { name: 'MISP Project', events: 45, iocs: 987, status: 'syncing', desc: 'Core MISP community feeds' },
                { name: 'ThreatFox', events: 34, iocs: 723, status: 'active', desc: 'Abuse.ch IOC sharing platform' },
              ].map((source, i) => (
                <div key={i} className="p-3 bg-[var(--bg-tertiary)] rounded-lg flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-lg bg-[var(--accent)]/10 flex items-center justify-center">
                      <Globe className="w-5 h-5 text-[var(--accent)]" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-[var(--text-primary)]">{source.name}</span>
                        <span className={clsx('w-2 h-2 rounded-full', source.status === 'active' ? 'bg-[var(--safe)]' : 'bg-[var(--warning)] animate-pulse')} />
                      </div>
                      <p className="text-xs text-[var(--text-muted)]">{source.desc}</p>
                    </div>
                  </div>
                  <div className="text-right">
                    <p className="text-sm font-bold text-[var(--accent)]">{source.events} events</p>
                    <p className="text-xs text-[var(--text-muted)]">{source.iocs.toLocaleString()} IOCs</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Community Stats */}
          <div className="card">
            <h3 className="font-semibold text-[var(--text-primary)] mb-4">Community Standing</h3>
            <div className="grid grid-cols-3 gap-4 text-center">
              <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
                <p className="text-2xl font-bold text-[var(--accent)]">#247</p>
                <p className="text-xs text-[var(--text-muted)]">Global Rank</p>
              </div>
              <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
                <p className="text-2xl font-bold text-[var(--safe)]">{feed.stats?.shared || 171}</p>
                <p className="text-xs text-[var(--text-muted)]">IOCs Contributed</p>
              </div>
              <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
                <p className="text-2xl font-bold text-[var(--warning)]">{feed.stats?.orgs || 12}</p>
                <p className="text-xs text-[var(--text-muted)]">Partner Orgs</p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}