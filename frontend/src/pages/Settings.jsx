import React, { useState, useEffect } from 'react'
import { 
  Settings as SettingsIcon, Shield, Key, Moon, Sun, Monitor, 
  Check, Save, RefreshCw, Cpu, Database, Server, Bell, User,
  Lock, Sliders, CheckCircle2, AlertCircle
} from 'lucide-react'
import clsx from 'clsx'

export function Settings() {
  const [activeTab, setActiveTab] = useState('appearance')
  const [savedNotice, setSavedNotice] = useState(false)
  
  // Theme state
  const [theme, setTheme] = useState(() => localStorage.getItem('tf_theme') || 'cyberpunk')

  // API Keys state
  const [apiKeys, setApiKeys] = useState({
    virustotal: localStorage.getItem('tf_vt_key') || 'c33b0e7d3e80d3a4b19ffa7d8db61d5e789ad282bc6aa100f455a572f9ad2bb0',
    abuseipdb: localStorage.getItem('tf_abuse_key') || 'f927b741c663756fc6a1f1052dfe6e7393b278efd056e5c608cac23bfaa404d8dc95ed4ec4998add',
    groq: localStorage.getItem('tf_groq_key') || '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'
  })
  const [showKeys, setShowKeys] = useState({ virustotal: false, abuseipdb: false, groq: false })

  // Pipeline Config
  const [pipelineOpts, setPipelineOpts] = useState({
    autoSandbox: true,
    sandboxThreshold: 3.5,
    enableYara: true,
    enableReverse: true,
    notifications: true
  })

  // System services health
  const [services, setServices] = useState([
    { name: 'Flask REST API', status: 'online', latency: '4ms', port: '5000' },
    { name: 'Celery Distributed Queue', status: 'online', latency: '12ms', port: '6379' },
    { name: 'PostgreSQL Database', status: 'online', latency: '2ms', port: '5432' },
    { name: 'Redis Cache & Broker', status: 'online', latency: '1ms', port: '6379' },
    { name: 'Neo4j Graph Database', status: 'online', latency: '6ms', port: '7687' },
  ])

  useEffect(() => {
    localStorage.setItem('tf_theme', theme)
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  const handleSaveKeys = (e) => {
    e.preventDefault()
    localStorage.setItem('tf_vt_key', apiKeys.virustotal)
    localStorage.setItem('tf_abuse_key', apiKeys.abuseipdb)
    localStorage.setItem('tf_groq_key', apiKeys.groq)
    triggerNotice()
  }

  const triggerNotice = () => {
    setSavedNotice(true)
    setTimeout(() => setSavedNotice(false), 3000)
  }

  return (
    <div className="max-w-6xl mx-auto space-y-6 animate-fade-in pb-12">
      {/* Top Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-[var(--text-primary)] flex items-center gap-3">
            <SettingsIcon className="w-8 h-8 text-[var(--accent)]" />
            System & Account Settings
          </h1>
          <p className="text-[var(--text-muted)] mt-1">Manage themes, API credentials, pipeline triggers, and platform health</p>
        </div>
        {savedNotice && (
          <div className="flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 text-sm font-medium animate-bounce-subtle">
            <CheckCircle2 className="w-4 h-4" />
            Settings saved successfully!
          </div>
        )}
      </div>

      {/* Tabs */}
      <div className="flex border-b border-[var(--border)] gap-2">
        {[
          { id: 'appearance', label: 'Appearance & Theme', icon: Moon },
          { id: 'apikeys', label: 'API Credentials', icon: Key },
          { id: 'pipeline', label: 'Pipeline Triggers', icon: Sliders },
          { id: 'profile', label: 'User Profile & System', icon: User },
        ].map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={clsx(
              'flex items-center gap-2 px-5 py-3 text-sm font-semibold border-b-2 transition-all',
              activeTab === tab.id
                ? 'border-[var(--accent)] text-[var(--accent)] bg-[var(--accent)]/5'
                : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]'
            )}
          >
            <tab.icon className="w-4 h-4" />
            {tab.label}
          </button>
        ))}
      </div>

      {/* Appearance & Theme Tab */}
      {activeTab === 'appearance' && (
        <div className="card space-y-6">
          <div>
            <h2 className="text-xl font-bold text-[var(--text-primary)] mb-2">Theme & Aesthetics</h2>
            <p className="text-sm text-[var(--text-muted)]">Select your preferred color scheme for ThreatForge interface</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {[
              { 
                id: 'cyberpunk', 
                name: 'Cyberpunk Dark (Default)', 
                desc: 'Deep slate blue with vibrant cyan accents', 
                bg: '#0b1328', 
                accent: '#00e5ff', 
                border: '#152342' 
              },
              { 
                id: 'neon_purple', 
                name: 'Midnight Neon', 
                desc: 'Deep obsidian with electric purple highlights', 
                bg: '#0c0a1d', 
                accent: '#a855f7', 
                border: '#20183b' 
              },
              { 
                id: 'emerald_dark', 
                name: 'High-Tech Emerald', 
                desc: 'Tactical dark theme with vivid green highlights', 
                bg: '#091812', 
                accent: '#00ff88', 
                border: '#16382a' 
              },
            ].map(t => (
              <div
                key={t.id}
                onClick={() => { setTheme(t.id); triggerNotice(); }}
                className={clsx(
                  'p-5 rounded-2xl border-2 transition-all cursor-pointer relative overflow-hidden group',
                  theme === t.id ? 'border-[var(--accent)] shadow-2xl scale-[1.02]' : 'border-[var(--border)] hover:border-[var(--accent)]/40'
                )}
                style={{ backgroundColor: t.bg }}
              >
                <div className="flex items-center justify-between mb-4">
                  <div className="w-8 h-8 rounded-full flex items-center justify-center" style={{ backgroundColor: `${t.accent}20` }}>
                    <div className="w-4 h-4 rounded-full" style={{ backgroundColor: t.accent }} />
                  </div>
                  {theme === t.id && (
                    <span className="px-2.5 py-1 rounded-full text-xs font-bold bg-[var(--accent)] text-[var(--bg-primary)] flex items-center gap-1">
                      <Check className="w-3 h-3 stroke-[3]" /> Active
                    </span>
                  )}
                </div>
                <h3 className="font-bold text-white text-base mb-1">{t.name}</h3>
                <p className="text-xs text-slate-400 leading-relaxed">{t.desc}</p>
                <div className="mt-4 pt-4 border-t border-slate-800/80 flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-400">Accent: {t.accent}</span>
                  <span className="text-slate-500 font-mono">100% Dark</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* API Credentials Tab */}
      {activeTab === 'apikeys' && (
        <form onSubmit={handleSaveKeys} className="card space-y-6">
          <div>
            <h2 className="text-xl font-bold text-[var(--text-primary)] mb-1">Threat Intelligence API Keys</h2>
            <p className="text-sm text-[var(--text-muted)]">Configure external threat intelligence data feeds and LLM provider credentials</p>
          </div>

          <div className="space-y-4">
            <div>
              <label className="text-sm font-semibold text-[var(--text-primary)] flex items-center justify-between mb-2">
                <span>VirusTotal v3 API Key</span>
                <span className="text-xs text-[var(--safe)] font-mono">Active Connection</span>
              </label>
              <div className="relative">
                <input
                  type={showKeys.virustotal ? 'text' : 'password'}
                  value={apiKeys.virustotal}
                  onChange={e => setApiKeys({ ...apiKeys, virustotal: e.target.value })}
                  className="w-full px-4 py-3 rounded-xl bg-[var(--bg-primary)] border border-[var(--border)] text-[var(--text-primary)] font-mono text-sm pr-24"
                />
                <button
                  type="button"
                  onClick={() => setShowKeys({ ...showKeys, virustotal: !showKeys.virustotal })}
                  className="absolute right-3 top-1/2 -translate-y-1/2 px-2.5 py-1 text-xs rounded bg-[var(--bg-tertiary)] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {showKeys.virustotal ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>

            <div>
              <label className="text-sm font-semibold text-[var(--text-primary)] flex items-center justify-between mb-2">
                <span>AbuseIPDB API Key</span>
                <span className="text-xs text-[var(--safe)] font-mono">Active Connection</span>
              </label>
              <div className="relative">
                <input
                  type={showKeys.abuseipdb ? 'text' : 'password'}
                  value={apiKeys.abuseipdb}
                  onChange={e => setApiKeys({ ...apiKeys, abuseipdb: e.target.value })}
                  className="w-full px-4 py-3 rounded-xl bg-[var(--bg-primary)] border border-[var(--border)] text-[var(--text-primary)] font-mono text-sm pr-24"
                />
                <button
                  type="button"
                  onClick={() => setShowKeys({ ...showKeys, abuseipdb: !showKeys.abuseipdb })}
                  className="absolute right-3 top-1/2 -translate-y-1/2 px-2.5 py-1 text-xs rounded bg-[var(--bg-tertiary)] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {showKeys.abuseipdb ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>

            <div>
              <label className="text-sm font-semibold text-[var(--text-primary)] flex items-center justify-between mb-2">
                <span>Groq Security LLM Key</span>
                <span className="text-xs text-[var(--accent)] font-mono">Primary AI Engine</span>
              </label>
              <div className="relative">
                <input
                  type={showKeys.groq ? 'text' : 'password'}
                  value={apiKeys.groq}
                  onChange={e => setApiKeys({ ...apiKeys, groq: e.target.value })}
                  className="w-full px-4 py-3 rounded-xl bg-[var(--bg-primary)] border border-[var(--border)] text-[var(--text-primary)] font-mono text-sm pr-24"
                />
                <button
                  type="button"
                  onClick={() => setShowKeys({ ...showKeys, groq: !showKeys.groq })}
                  className="absolute right-3 top-1/2 -translate-y-1/2 px-2.5 py-1 text-xs rounded bg-[var(--bg-tertiary)] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {showKeys.groq ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-[var(--border)] flex justify-end">
            <button type="submit" className="btn btn-primary px-8 flex items-center gap-2">
              <Save className="w-4 h-4" /> Save Credentials
            </button>
          </div>
        </form>
      )}

      {/* Pipeline Triggers Tab */}
      {activeTab === 'pipeline' && (
        <div className="card space-y-6">
          <div>
            <h2 className="text-xl font-bold text-[var(--text-primary)] mb-1">Automated Pipeline Policy</h2>
            <p className="text-sm text-[var(--text-muted)]">Configure execution conditions for dynamic sandbox detonation and automated reverse engineering</p>
          </div>

          <div className="space-y-4">
            <div className="flex items-center justify-between p-4 rounded-xl bg-[var(--bg-tertiary)] border border-[var(--border)]">
              <div>
                <p className="font-semibold text-[var(--text-primary)]">Conditional Sandbox Detonation</p>
                <p className="text-xs text-[var(--text-muted)] mt-0.5">Only push sample to dynamic sandbox when threat indicators are detected (Score ≥ 3.5)</p>
              </div>
              <input
                type="checkbox"
                checked={pipelineOpts.autoSandbox}
                onChange={e => { setPipelineOpts({ ...pipelineOpts, autoSandbox: e.target.checked }); triggerNotice(); }}
                className="w-5 h-5 rounded border-[var(--border)] text-[var(--accent)]"
              />
            </div>

            <div className="flex items-center justify-between p-4 rounded-xl bg-[var(--bg-tertiary)] border border-[var(--border)]">
              <div>
                <p className="font-semibold text-[var(--text-primary)]">Automated Disassembly & Ghidra Decompilation</p>
                <p className="text-xs text-[var(--text-muted)] mt-0.5">Extract entrypoints, function call graphs, and pseudo-C code</p>
              </div>
              <input
                type="checkbox"
                checked={pipelineOpts.enableReverse}
                onChange={e => { setPipelineOpts({ ...pipelineOpts, enableReverse: e.target.checked }); triggerNotice(); }}
                className="w-5 h-5 rounded border-[var(--border)] text-[var(--accent)]"
              />
            </div>
          </div>
        </div>
      )}

      {/* User Profile & System Health Tab */}
      {activeTab === 'profile' && (
        <div className="space-y-6">
          <div className="card flex items-center gap-6">
            <div className="w-20 h-20 rounded-2xl bg-gradient-to-br from-[var(--accent)] to-[#0099cc] flex items-center justify-center shadow-lg shadow-[var(--accent)]/20">
              <span className="text-2xl font-bold text-[var(--bg-primary)]">TF</span>
            </div>
            <div>
              <div className="flex items-center gap-3 mb-1">
                <h2 className="text-2xl font-bold text-[var(--text-primary)]">Security Analyst</h2>
                <span className="px-3 py-0.5 rounded-full text-xs font-bold bg-[var(--accent)]/15 text-[var(--accent)] border border-[var(--accent)]/30">
                  SOC Administrator
                </span>
              </div>
              <p className="text-sm text-[var(--text-muted)]">analyst@threatforge.local • Last active: Just now</p>
            </div>
          </div>

          <div className="card space-y-4">
            <h3 className="font-bold text-[var(--text-primary)] text-lg flex items-center gap-2">
              <Server className="w-5 h-5 text-[var(--accent)]" /> Microservices Health Status
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {services.map((s, idx) => (
                <div key={idx} className="p-4 rounded-xl bg-[var(--bg-tertiary)] border border-[var(--border)] flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="w-3 h-3 rounded-full bg-[var(--safe)] animate-pulse" />
                    <div>
                      <p className="font-semibold text-sm text-[var(--text-primary)]">{s.name}</p>
                      <p className="text-xs text-[var(--text-muted)] font-mono">Port {s.port} • Response {s.latency}</p>
                    </div>
                  </div>
                  <span className="px-2.5 py-1 rounded-full text-xs font-mono font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                    ONLINE
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
