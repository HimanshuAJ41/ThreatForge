import React, { useState } from 'react'
import { clsx } from 'clsx'
import { 
  Binary, Shield, Globe, Gauge, Cpu, Network, Check,
  Loader2, Sparkles, Activity, ChevronDown, ChevronUp, Layers, Circle
} from 'lucide-react'

export function ConfirmationModal({ isOpen, onClose, onConfirm, title, message, confirmText = 'Confirm', cancelText = 'Cancel' }) {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="relative w-full max-w-md p-6 rounded-2xl bg-[var(--bg-card)] border border-[var(--border)] shadow-2xl animate-in zoom-in-95 duration-200">
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 rounded-full bg-[var(--critical)]/20 text-[var(--critical)] flex items-center justify-center">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M10.29 8.21a7 7 0 0 0 6.72 8.21" />
              <path d="M12 17h.01" />
            </svg>
          </div>
          <h3 className="text-lg font-bold text-[var(--text-primary)]">{title}</h3>
        </div>
        <p className="text-[var(--text-muted)] mb-6 leading-relaxed">{message}</p>
        <div className="flex justify-end gap-3">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-lg text-sm font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-tertiary)] transition-all"
          >
            {cancelText}
          </button>
          <button
            onClick={onConfirm}
            className="px-4 py-2 rounded-lg text-sm font-bold text-white bg-[var(--critical)] hover:bg-red-600 transition-all shadow-lg shadow-red-500/20"
          >
            {confirmText}
          </button>
        </div>
      </div>
    </div>
  );
}

export function StatCard({ title, value, icon: Icon, trend, color = 'accent', description }) {
  const colorClasses = {
    accent: 'bg-gradient-to-br from-[var(--accent)]/20 to-[var(--accent)]/5 border-[var(--accent)]/30',
    critical: 'bg-gradient-to-br from-[var(--critical)]/20 to-[var(--critical)]/5 border-[var(--critical)]/30',
    warning: 'bg-gradient-to-br from-[var(--warning)]/20 to-[var(--warning)]/5 border-[var(--warning)]/30',
    safe: 'bg-gradient-to-br from-[var(--safe)]/20 to-[var(--safe)]/5 border-[var(--safe)]/30',
  }

  return (
    <div className={clsx(
      'relative p-6 rounded-2xl border transition-all hover:shadow-[0_0_30px_rgba(0,229,255,0.1)]',
      colorClasses[color]
    )}>
      <div className="flex items-start justify-between">
        <div className="flex-1">
          <p className="text-sm text-[var(--text-muted)] uppercase tracking-wider mb-2">{title}</p>
          <p className="text-3xl font-bold text-[var(--text-primary)]">{value}</p>
          {description && (
            <p className="text-xs text-[var(--text-muted)] mt-2">{description}</p>
          )}
        </div>
        <div className={clsx(
          'w-12 h-12 rounded-xl flex items-center justify-center',
          color === 'accent' && 'bg-[var(--accent)]/20 text-[var(--accent)]',
          color === 'critical' && 'bg-[var(--critical)]/20 text-[var(--critical)]',
          color === 'warning' && 'bg-[var(--warning)]/20 text-[var(--warning)]',
          color === 'safe' && 'bg-[var(--safe)]/20 text-[var(--safe)]',
        )}>
          {Icon && <Icon size={24} />}
        </div>
      </div>
      {trend && (
        <div className="mt-4 pt-4 border-t border-[var(--border)] flex items-center justify-between">
          <span className={clsx(
            'text-sm font-medium',
            trend >= 0 ? 'text-[var(--safe)]' : 'text-[var(--critical)]'
          )}>
            {trend >= 0 ? '+' : ''}{trend}% vs last week
          </span>
          <span className="text-xs text-[var(--text-muted)]">Updated just now</span>
        </div>
      )}
    </div>
  )
}

export function ThreatTable({ scans, onAction }) {
  const severityColors = {
    CRITICAL: 'bg-[var(--critical)]/20 text-[var(--critical)]',
    HIGH: 'bg-[var(--warning)]/20 text-[var(--warning)]',
    MEDIUM: 'bg-[var(--warning)]/20 text-[var(--warning)]',
    LOW: 'bg-[var(--safe)]/20 text-[var(--safe)]',
  }

  return (
    <div className="overflow-x-auto overflow-y-auto max-h-[600px] rounded-xl border border-[var(--border)] relative">
      <table className="w-full text-left">
        <thead className="sticky top-0 bg-[var(--bg-card)] z-10">
          <tr className="border-b border-[var(--border)]">
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">File</th>
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">SHA256</th>
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">Score</th>
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">Severity</th>
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">Status</th>
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">Time</th>
            <th className="px-4 py-3 text-left text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-[var(--border)]">
          {scans.map((scan) => (
            <tr key={scan.file_id} className="hover:bg-[var(--bg-secondary)] transition-colors">
              <td className="px-4 py-3">
                <div className="font-mono text-sm text-[var(--text-primary)]">{scan.filename}</div>
              </td>
              <td className="px-4 py-3">
                <code className="font-mono text-xs text-[var(--text-muted)]">{scan.sha256?.slice(0, 16)}...</code>
              </td>
              <td className="px-4 py-3">
                <div className="flex items-center gap-2">
                  <div className="w-24 h-2 bg-[var(--bg-tertiary)] rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-[var(--accent)] to-[#0099cc] transition-all duration-500"
                      style={{ width: `${Math.min(scan.score * 10, 100)}%` }}
                    />
                  </div>
                  <span className="font-mono font-bold text-[var(--accent)]">{scan.score}/10</span>
                </div>
              </td>
              <td className="px-4 py-3">
                <span className={clsx(
                  'px-2 py-1 rounded-full text-xs font-medium',
                  severityColors[scan.severity] || severityColors.LOW
                )}>
                  {scan.severity}
                </span>
              </td>
              <td className="px-4 py-3">
                <span className="px-2 py-1 rounded-full text-xs font-medium bg-[var(--accent)]/20 text-[var(--accent)]">
                  {scan.status || 'completed'}
                </span>
              </td>
              <td className="px-4 py-3 text-sm text-[var(--text-muted)]">
                {scan.created_at ? new Date(scan.created_at).toLocaleString() : '—'}
              </td>
              <td className="px-4 py-3">
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => onAction?.('view', scan)}
                    className="p-1.5 rounded hover:bg-[var(--border)] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
                    title="View Report"
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                      <circle cx="12" cy="12" r="3" />
                    </svg>
                  </button>
                  <button
                    onClick={() => onAction?.('graph', scan)}
                    className="p-1.5 rounded hover:bg-[var(--border)] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
                    title="View Graph"
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                      <circle cx="8.5" cy="8.5" r="1.5" />
                      <circle cx="15.5" cy="15.5" r="1.5" />
                      <circle cx="15.5" cy="8.5" r="1.5" />
                      <circle cx="8.5" cy="15.5" r="1.5" />
                    </svg>
                  </button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {scans.length === 0 && (
        <div className="p-12 text-center text-[var(--text-muted)]">
          <svg className="w-12 h-12 mx-auto mb-4 opacity-50" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
            <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
            <line x1="9" y1="9" x2="15" y2="15" />
            <line x1="15" y1="9" x2="9" y2="15" />
          </svg>
          <p>No scans yet. Upload a file to begin analysis.</p>
        </div>
      )}
    </div>
  )
}

export function PipelineBar({ currentStage, completedStages = [], stageProgress = {}, latestLog = '' }) {
  const [selectedStage, setSelectedStage] = useState(null)
  const [showSubtasks, setShowSubtasks] = useState(true)

  const stageConfig = [
    {
      id: 'static',
      label: 'Static Analysis',
      shortLabel: 'Static',
      icon: Binary,
      color: '#00e5ff',
      shadowColor: 'rgba(0, 229, 255, 0.4)',
      gradient: 'from-cyan-500 to-blue-600',
      description: 'PE headers, section entropy & import analysis',
      subtasks: [
        'PE Header & Section Entropy',
        'Import & Export Table Scan',
        'Obfuscated String Extraction',
        'Signature & Format Verification'
      ]
    },
    {
      id: 'yara',
      label: 'YARA Scanning',
      shortLabel: 'YARA',
      icon: Shield,
      color: '#ff8c00',
      shadowColor: 'rgba(255, 140, 0, 0.4)',
      gradient: 'from-amber-500 to-orange-600',
      description: 'Signature matching against 4000+ malware rules',
      subtasks: [
        'Rule Database Indexing',
        'Pattern Matching Engine Execution',
        'Malware Family Classification',
        'Match Severity & Score Assignment'
      ]
    },
    {
      id: 'enrichment',
      label: 'Threat Enrichment',
      shortLabel: 'Enrich',
      icon: Globe,
      color: '#ffcc00',
      shadowColor: 'rgba(255, 204, 0, 0.4)',
      gradient: 'from-yellow-400 to-amber-500',
      description: 'Multi-feed reputation (VT, AbuseIPDB, URLhaus)',
      subtasks: [
        'VirusTotal Hash Reputation',
        'AbuseIPDB IP Confidence Lookup',
        'URLhaus Malicious Domain Scan',
        'IOC Extraction & GeoIP Enrichment'
      ]
    },
    {
      id: 'scoring',
      label: 'Threat Scoring',
      shortLabel: 'Score',
      icon: Gauge,
      color: '#00ff88',
      shadowColor: 'rgba(0, 255, 136, 0.4)',
      gradient: 'from-emerald-400 to-teal-500',
      description: 'Composite risk scoring & severity heuristics',
      subtasks: [
        'Heuristic Weight Aggregation',
        'Composite Risk Matrix Calculation',
        'Severity Grade Mapping (0-10)',
        'Confidence Rating & Anomaly Index'
      ]
    },
    {
      id: 'sandbox',
      label: 'Dynamic Sandbox',
      shortLabel: 'Sandbox',
      icon: Activity,
      color: '#ff3b3b',
      shadowColor: 'rgba(255, 59, 59, 0.4)',
      gradient: 'from-rose-500 to-red-600',
      description: 'Conditional detonation based on threat evaluation',
      subtasks: [
        'Threat Threshold Evaluation (Score ≥ 3.5 / YARA)',
        'Detonation Container Spawning',
        'Behavioral Process Tree & Registry Tracking',
        'C2 Network Flow Extraction'
      ]
    },
    {
      id: 'reverse',
      label: 'Reverse Engineering',
      shortLabel: 'Reverse',
      icon: Layers,
      color: '#a855f7',
      shadowColor: 'rgba(168, 85, 247, 0.4)',
      gradient: 'from-purple-500 to-indigo-600',
      description: 'Radare2 / Ghidra disassembly & decompilation',
      subtasks: [
        'Entrypoint & Assembly Parsing',
        'Export & Internal Function Discovery',
        'Ghidra Decompilation Generation',
        'Control Flow Graph Reconstruction'
      ]
    },
    {
      id: 'ai_report',
      label: 'AI Synthesis',
      shortLabel: 'AI Report',
      icon: Cpu,
      color: '#3b82f6',
      shadowColor: 'rgba(59, 130, 246, 0.4)',
      gradient: 'from-blue-500 to-indigo-600',
      description: 'LLM security report & executive summary',
      subtasks: [
        'Telemetry Context Assembly',
        'Security LLM Engine Prompting',
        'Executive Threat Summary',
        'Actionable Mitigation & SOAR Plan'
      ]
    },
    {
      id: 'graph',
      label: 'Graph Intelligence',
      shortLabel: 'Graph',
      icon: Network,
      color: '#ec4899',
      shadowColor: 'rgba(236, 72, 153, 0.4)',
      gradient: 'from-pink-500 to-rose-600',
      description: 'Neo4j visual relationship mapping & cluster sync',
      subtasks: [
        'Neo4j Node Generation',
        'Relationship Edge Mapping',
        'Threat Cluster Topology Linkage',
        'Graph Database State Sync'
      ]
    },
  ]

  const totalStages = stageConfig.length
  const currentStageIndex = stageConfig.findIndex(s => s.id === currentStage)
  
  const completedCount = isNaN(currentStageIndex) || currentStageIndex < 0 
    ? (completedStages.length === totalStages ? totalStages : 0)
    : Math.max(completedStages.length, currentStageIndex)

  const isComplete = completedCount === totalStages || (currentStage === 'graph' && completedStages.includes('graph'))

  let progressPercent = 0
  if (isComplete) {
    progressPercent = 100
  } else if (currentStageIndex >= 0) {
    const baseProgress = (currentStageIndex / totalStages) * 100
    const stageWeight = 100 / totalStages
    const currentProgressInStage = (stageProgress[currentStage] || 50) / 100
    progressPercent = Math.min(Math.round(baseProgress + stageWeight * currentProgressInStage), 99)
  }

  const railPercent = isComplete 
    ? 100 
    : (currentStageIndex >= 0 ? Math.min(((currentStageIndex + 0.5) / totalStages) * 100, 95) : 0)

  return (
    <div className="relative w-full rounded-2xl bg-[#0b1328] border border-[var(--border)] p-6 backdrop-blur-xl shadow-2xl overflow-hidden">
      <div 
        className="absolute -top-20 left-1/2 -translate-x-1/2 w-full max-w-lg h-36 blur-3xl opacity-15 pointer-events-none rounded-full transition-all duration-700"
        style={{ 
          background: isComplete 
            ? 'radial-gradient(circle, #00ff88 0%, transparent 70%)'
            : currentStageIndex >= 0 
              ? `radial-gradient(circle, ${stageConfig[currentStageIndex]?.color || '#00e5ff'} 0%, transparent 70%)` 
              : 'radial-gradient(circle, #00e5ff 0%, transparent 70%)'
        }}
      />

      <div className="relative z-10 mb-8 flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[var(--border)]/60">
        <div className="flex items-center gap-3">
          <div className={clsx(
            "w-11 h-11 rounded-xl flex items-center justify-center shadow-lg transition-all duration-500",
            isComplete 
              ? "bg-gradient-to-br from-emerald-400 to-teal-600 text-white shadow-emerald-500/30" 
              : "bg-gradient-to-br from-[var(--accent)]/20 to-[#0c1833] border border-[var(--accent)]/40 text-[var(--accent)] shadow-[var(--accent)]/20"
          )}>
            {isComplete ? (
              <Check className="w-6 h-6 stroke-[3]" />
            ) : (
              <Activity className="w-6 h-6 animate-pulse text-[var(--accent)]" />
            )}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold tracking-wider uppercase text-[var(--text-muted)] font-mono">
                Pipeline Orchestration Engine
              </span>
            </div>
            <h4 className="text-base font-bold text-[var(--text-primary)] flex items-center gap-2">
              {isComplete ? (
                <span className="text-emerald-400 flex items-center gap-1.5">
                  <Sparkles className="w-4 h-4" /> All {totalStages} Stages Completed Successfully
                </span>
              ) : currentStageIndex >= 0 ? (
                <span className="flex items-center gap-2">
                  Stage {currentStageIndex + 1} of {totalStages}:
                  <span style={{ color: stageConfig[currentStageIndex]?.color }} className="font-bold">
                    {stageConfig[currentStageIndex]?.label}
                  </span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-[var(--accent)]/15 text-[var(--accent)] border border-[var(--accent)]/30 animate-pulse">
                    PROCESSING
                  </span>
                </span>
              ) : (
                <span className="text-[var(--text-muted)]">Awaiting Pipeline Trigger...</span>
              )}
            </h4>
          </div>
        </div>

        <div className="flex items-center gap-4 self-end md:self-center">
          <div className="flex flex-col items-end">
            <span className="text-[10px] text-[var(--text-muted)] font-mono uppercase tracking-wider">Overall Progress</span>
            <span className="text-lg font-bold font-mono text-[var(--accent)] drop-shadow-[0_0_8px_rgba(0,229,255,0.4)]">
              {progressPercent}%
            </span>
          </div>

          <div className="w-36 h-3 bg-[#070d1a] rounded-full overflow-hidden border border-[var(--border)] relative">
            <div
              className="h-full bg-gradient-to-r from-[var(--accent)] via-[#00ccff] to-[#00ff88] transition-all duration-700 ease-out relative overflow-hidden"
              style={{ width: `${progressPercent}%` }}
            >
              <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/40 to-transparent animate-shimmer" />
            </div>
          </div>

          <button
            onClick={() => setShowSubtasks(!showSubtasks)}
            className="flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg bg-[var(--bg-tertiary)] hover:bg-[var(--border)] border border-[var(--border)] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-all"
          >
            {showSubtasks ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            <span>{showSubtasks ? 'Hide Cards' : 'Show Cards'}</span>
          </button>
        </div>
      </div>

      <div className="relative pt-4 pb-6 px-2 md:px-4">
        <div className="absolute top-[44px] left-6 right-6 h-1 bg-[#152342] rounded-full z-0 overflow-hidden">
          <div
            className="h-full bg-gradient-to-r from-[#00e5ff] via-[#a855f7] to-[#00ff88] rounded-full transition-all duration-700 ease-out"
            style={{ 
              width: `${railPercent}%`,
              boxShadow: '0 0 14px #00e5ff, 0 0 8px #00ff88'
            }}
          />
          {!isComplete && currentStageIndex >= 0 && (
            <div
              className="absolute top-0 h-full w-28 bg-gradient-to-r from-transparent via-white to-transparent animate-laser-flow opacity-90"
              style={{ left: `${Math.max(railPercent - 15, 0)}%` }}
            />
          )}
        </div>

        <div className="relative z-10 flex justify-between items-start w-full gap-1">
          {stageConfig.map((stage, index) => {
            const isCompleted = isComplete || completedStages.includes(stage.id) || (currentStageIndex >= 0 && index < currentStageIndex)
            const isCurrent = !isComplete && (currentStage === stage.id || (currentStageIndex === index))
            const isFuture = !isCompleted && !isCurrent
            const isSelected = selectedStage === stage.id
            const stageColor = stage.color
            const Icon = stage.icon
            const stageProg = isCompleted ? 100 : (isCurrent ? (stageProgress[stage.id] || 50) : 0)

            return (
              <div
                key={stage.id}
                onClick={() => setSelectedStage(isSelected ? null : stage.id)}
                className="flex-1 min-w-0 max-w-[110px] flex flex-col items-center relative group cursor-pointer transition-all duration-300 transform hover:-translate-y-1"
              >
                <div className="relative w-14 h-14 flex items-center justify-center">
                  {isCurrent && (
                    <div 
                      className="absolute inset-0 rounded-full animate-ping opacity-30 pointer-events-none"
                      style={{ backgroundColor: stageColor }}
                    />
                  )}
                  {isCurrent && (
                    <div 
                      className="absolute -inset-1.5 rounded-full border-2 border-dashed animate-spin-slow opacity-80 pointer-events-none"
                      style={{ borderColor: stageColor }}
                    />
                  )}
                  <div
                    className={clsx(
                      'relative w-13 h-13 rounded-full flex items-center justify-center transition-all duration-300 z-10 border-2',
                      isCompleted && 'bg-[#0e1e3b] text-white border-emerald-400 shadow-[0_0_15px_rgba(0,255,136,0.3)]',
                      isCurrent && 'bg-[#0a1428] text-white scale-110 shadow-2xl z-20',
                      isFuture && 'bg-[#0b1428] border-[#1e2e50] text-[var(--text-muted)] opacity-60 group-hover:opacity-100 group-hover:border-[var(--accent)]/50'
                    )}
                    style={{
                      borderColor: isCurrent ? stageColor : (isCompleted ? '#00ff88' : undefined),
                      boxShadow: isCurrent ? `0 0 25px ${stage.shadowColor}` : undefined
                    }}
                  >
                    <Icon 
                      className={clsx(
                        "w-6 h-6 transition-transform duration-300 group-hover:scale-110",
                        isCurrent && "animate-pulse"
                      )} 
                      style={{ color: isCompleted ? '#00ff88' : (isCurrent ? stageColor : undefined) }}
                    />
                  </div>
                  <div
                    className={clsx(
                      'absolute -top-1 -right-1 w-5 h-5 rounded-full text-[10px] font-bold flex items-center justify-center transition-all duration-300 z-30 shadow-md',
                      isCompleted ? 'bg-emerald-500 text-[var(--bg-primary)] shadow-emerald-500/50' :
                      isCurrent ? 'bg-[var(--accent)] text-[var(--bg-primary)] animate-bounce-subtle shadow-[var(--accent)]/50' :
                      'bg-[#121f3b] text-[var(--text-muted)] border border-[var(--border)]'
                    )}
                  >
                    {isCompleted ? (
                      <Check className="w-3.5 h-3.5 stroke-[3.5]" />
                    ) : (
                      <span className="font-mono">{index + 1}</span>
                    )}
                  </div>
                </div>

                <div className="mt-3 flex flex-col items-center gap-1 w-full text-center select-none">
                  <span
                    className={clsx(
                      'text-xs font-bold transition-all duration-300 truncate w-full px-1',
                      isCompleted && 'text-[var(--text-primary)]',
                      isCurrent && 'scale-105',
                      isFuture && 'text-[var(--text-muted)] font-normal'
                    )}
                    style={{ color: isCurrent ? stageColor : undefined }}
                  >
                    {stage.shortLabel}
                  </span>
                  <div className="h-5 flex items-center justify-center">
                    {isCompleted && (
                      <span className="px-2 py-0.5 rounded-full text-[9px] font-mono font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                        ✓ Done
                      </span>
                    )}
                    {isCurrent && (
                      <span 
                        className="px-2 py-0.5 rounded-full text-[9px] font-mono font-bold border animate-pulse"
                        style={{ 
                          backgroundColor: `${stageColor}20`, 
                          borderColor: `${stageColor}50`,
                          color: stageColor 
                        }}
                      >
                        ⚡ {Math.round(stageProg)}%
                      </span>
                    )}
                    {isFuture && (
                      <span className="px-2 py-0.5 rounded-full text-[9px] font-mono text-[var(--text-muted)] bg-[#0c162d] border border-[#1c2c4f]">
                        Queued
                      </span>
                    )}
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      </div>

      {showSubtasks && (
        <div className="mt-4 pt-6 border-t border-[var(--border)]/60 animate-fade-in">
          <div className="flex items-center justify-between mb-4">
            <h5 className="text-xs font-bold uppercase tracking-wider text-[var(--text-muted)] flex items-center gap-2 font-mono">
              <Layers className="w-4 h-4 text-[var(--accent)]" />
              Live Stage Sub-tasks Breakdown
            </h5>
            {latestLog && (
              <div className="text-xs font-mono text-[var(--accent)] bg-[var(--accent)]/10 px-3 py-1 rounded-full border border-[var(--accent)]/20 truncate max-w-md animate-pulse">
                ⚡ {latestLog}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {stageConfig.map((stage, idx) => {
              const isCompleted = isComplete || completedStages.includes(stage.id) || (currentStageIndex >= 0 && idx < currentStageIndex)
              const isCurrent = !isComplete && (currentStage === stage.id || (currentStageIndex === idx))
              const isFuture = !isCompleted && !isCurrent
              const stageColor = stage.color
              const Icon = stage.icon
              const stageProg = isCompleted ? 100 : (isCurrent ? (stageProgress[stage.id] || 50) : 0)

              const completedSubtaskCount = isCompleted 
                ? stage.subtasks.length 
                : (isCurrent ? Math.min(Math.floor((stageProg / 100) * stage.subtasks.length), stage.subtasks.length - 1) : 0)

              return (
                <div
                  key={stage.id}
                  className={clsx(
                    "p-4 rounded-xl border transition-all duration-300 relative overflow-hidden group cursor-pointer",
                    isCompleted && "bg-[#0b162c]/60 border-emerald-500/30 hover:border-emerald-500/60 shadow-lg shadow-emerald-500/5",
                    isCurrent && "bg-[#0c1833] border-2 shadow-xl shadow-[var(--accent)]/10 scale-[1.02]",
                    isFuture && "bg-[#091122]/40 border-[var(--border)]/60 opacity-60 hover:opacity-100 hover:border-[var(--border)]"
                  )}
                  style={{ borderColor: isCurrent ? stageColor : undefined }}
                >
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2.5">
                      <div className="w-8 h-8 rounded-lg flex items-center justify-center" style={{ backgroundColor: `${stageColor}20`, color: stageColor }}>
                        <Icon className="w-4 h-4" />
                      </div>
                      <div>
                        <h6 className="text-sm font-bold text-[var(--text-primary)] leading-none">{stage.label}</h6>
                        <span className="text-[10px] text-[var(--text-muted)] font-mono">Stage 0{idx + 1}</span>
                      </div>
                    </div>
                    <span className={clsx(
                      "text-[10px] font-mono font-bold px-2 py-0.5 rounded-full uppercase tracking-wider",
                      isCompleted && "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30",
                      isCurrent && "bg-[var(--accent)]/15 text-[var(--accent)] border border-[var(--accent)]/30 animate-pulse",
                      isFuture && "bg-[var(--bg-tertiary)] text-[var(--text-muted)] border border-[var(--border)]"
                    )}>
                      {isCompleted ? 'Completed' : (isCurrent ? 'Processing' : 'Queued')}
                    </span>
                  </div>
                  <div className="w-full bg-[var(--bg-tertiary)] h-1.5 rounded-full overflow-hidden mb-3 border border-[var(--border)]/40">
                    <div className="h-full rounded-full transition-all duration-500" style={{ width: `${stageProg}%`, backgroundColor: isCompleted ? '#00ff88' : (isCurrent ? stageColor : 'var(--border)') }} />
                  </div>
                  <div className="space-y-1.5 pt-1">
                    {stage.subtasks.map((task, tIdx) => {
                      const isTaskDone = isCompleted || (isCurrent && tIdx < completedSubtaskCount)
                      const isTaskActive = isCurrent && tIdx === completedSubtaskCount
                      return (
                        <div key={tIdx} className="flex items-center gap-2 text-[11px] leading-tight">
                          {isTaskDone ? <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0 stroke-[3]" /> : isTaskActive ? <Loader2 className="w-3.5 h-3.5 text-[var(--accent)] animate-spin shrink-0" /> : <Circle className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0 opacity-40" />}
                          <span className={clsx(isTaskDone && "text-[var(--text-primary)] font-medium line-through opacity-80", isTaskActive && "text-[var(--accent)] font-semibold animate-pulse", !isTaskDone && !isTaskActive && "text-[var(--text-muted)] opacity-60")}>{task}</span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}

export function LiveLog({ logs }) {
  return (
    <div className="h-96 bg-[var(--bg-tertiary)] rounded-xl border border-[var(--border)] font-mono text-xs overflow-hidden flex flex-col">
      <div className="px-4 py-2 border-b border-[var(--border)] flex items-center justify-between bg-[var(--bg-card)]/50">
        <span className="text-[var(--text-muted)] font-semibold uppercase tracking-wider">Live Analysis Log</span>
        <span className="flex items-center gap-2 text-xs">
          <span className="w-2 h-2 rounded-full bg-[var(--safe)] animate-pulse" />
          LIVE
        </span>
      </div>
      <div className="flex-1 overflow-y-auto p-4 space-y-2 custom-scrollbar" ref={el => el && (el.scrollTop = el.scrollHeight)}>
        {logs.map((log, i) => (
          <div key={i} className="flex gap-3 group">
            <span className="text-[var(--accent)] opacity-40 shrink-0">[{log.time}]</span>
            <span className={clsx(
              'leading-relaxed transition-colors',
              log.level === 'error' && 'text-[var(--critical)] font-medium',
              log.level === 'warn' && 'text-[var(--warning)]',
              log.level === 'success' && 'text-[var(--safe)] font-medium',
              log.level === 'info' && 'text-[var(--text-primary)] opacity-80'
            )}>
              {log.message}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

export function SoarActions({ iocs, onAction }) {
  return (
    <div className="space-y-3">
      <h4 className="text-sm font-semibold text-[var(--text-primary)]">SOAR Actions</h4>

      {iocs.ipv4?.slice(0, 3).map((ip) => (
        <button
          key={ip}
          onClick={() => onAction?.('block', { type: 'ip', value: ip })}
          className="w-full flex items-center justify-between p-3 rounded-lg bg-[var(--bg-tertiary)] border border-[var(--border)] hover:border-[var(--critical)]/50 hover:bg-[var(--critical)]/10 transition-all group"
        >
          <div className="flex items-center gap-2">
            <svg className="w-5 h-5 text-[var(--critical)] transition-transform group-hover:scale-110" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
            <span className="font-mono text-sm text-[var(--text-primary)]">{ip}</span>
          </div>
          <span className="text-xs text-[var(--critical)] font-bold uppercase tracking-tighter">Block IP</span>
        </button>
      ))}

      {iocs.domains?.slice(0, 2).map((domain) => (
        <button
          key={domain}
          onClick={() => onAction?.('block', { type: 'domain', value: domain })}
          className="w-full flex items-center justify-between p-3 rounded-lg bg-[var(--bg-tertiary)] border border-[var(--border)] hover:border-[var(--warning)]/50 hover:bg-[var(--warning)]/10 transition-all group"
        >
          <div className="flex items-center gap-2">
            <svg className="w-5 h-5 text-[var(--warning)] transition-transform group-hover:scale-110" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10" />
              <line x1="2" y1="12" x2="22" y2="12" />
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
            </svg>
            <span className="font-mono text-sm truncate max-w-[200px] text-[var(--text-primary)]">{domain}</span>
          </div>
          <span className="text-xs text-[var(--warning)] font-bold uppercase tracking-tighter">Block Domain</span>
        </button>
      ))}

      <button
        onClick={() => onAction?.('misp')}
        className="w-full flex items-center justify-center gap-2 p-3 rounded-lg bg-[var(--bg-tertiary)] border border-[var(--border)] hover:border-[var(--accent)]/50 hover:bg-[var(--accent)]/10 transition-all group"
      >
        <svg className="w-5 h-5 text-[var(--accent)] transition-transform group-hover:rotate-12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" />
          <circle cx="9" cy="7" r="4" />
          <path d="M23 21v-2a4 4 0 0 0-3-3.87" />
          <path d="M16 3.13a4 4 0 0 1 0 7.75" />
        </svg>
        <span className="text-[var(--accent)] font-bold uppercase tracking-tighter text-xs">Push All IOCs to MISP</span>
      </button>
    </div>
  )
}

