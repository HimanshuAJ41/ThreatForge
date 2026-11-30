import React, { useState, useEffect, useRef } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import {
  Upload as UploadIcon, Shield, FileText, X, CheckCircle, AlertCircle, Loader2,
  Settings, Zap, Eye, Network, Trash2, Send, RefreshCw, PlusCircle, XCircle
} from 'lucide-react'
import clsx from 'clsx'
import { uploadFile, startAnalysis, getStatus } from '../api/threatforge'
import { PipelineBar, LiveLog, SoarActions } from '../components/UIComponents'

const STAGES = [
  { id: 'static', label: 'Static Analysis', icon: FileText },
  { id: 'yara', label: 'YARA Scanning', icon: Shield },
  { id: 'enrichment', label: 'Threat Enrichment', icon: Network },
  { id: 'scoring', label: 'Threat Scoring', icon: Zap },
  { id: 'sandbox', label: 'Dynamic Sandbox', icon: Shield },
  { id: 'reverse', label: 'Reverse Eng.', icon: FileText },
  { id: 'ai_report', label: 'AI Synthesis', icon: FileText },
  { id: 'graph', label: 'Graph Intelligence', icon: Network },
]

export function Upload() {
  const navigate = useNavigate()
  const location = useLocation()
  const [file, setFile] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [config, setConfig] = useState({
    static: true,
    yara: true,
    virustotal: true,
    abuseipdb: true,
    urlhaus: true,
    sandbox: false,
    memory: false,
  })
  const [taskId, setTaskId] = useState(null)
  const [status, setStatus] = useState(null)
  const [progress, setProgress] = useState(0)
  const [currentStage, setCurrentStage] = useState(0)
  const [logs, setLogs] = useState([])
  const [results, setResults] = useState(null)
  const [completedStages, setCompletedStages] = useState([])
  const logRef = useRef(null)
  const isCancelledRef = useRef(false)
  const pollTimeoutRef = useRef(null)

  useEffect(() => {
    if (location.search.includes('runMock=true')) {
      const mockFile = new File(['MZHeaderDummyBinaryContentForMockScan'], 'suspicious_payload_v2.exe', { type: 'application/x-msdownload' })
      setFile(mockFile)
    }
  }, [location.search])

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight
    }
  }, [logs])

  const addLog = (message, level = 'info') => {
    setLogs(prev => [...prev, { time: new Date().toLocaleTimeString(), message, level }])
  }

  const handleDrag = (e) => {
    e.preventDefault()
    e.stopPropagation()
    setDragging(e.type === 'dragover' || e.type === 'dragenter')
  }

  const handleDrop = (e) => {
    e.preventDefault()
    e.stopPropagation()
    setDragging(false)
    if (e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0])
    }
  }

  const handleFileSelect = (e) => {
    if (e.target.files[0]) {
      setFile(e.target.files[0])
    }
  }

  const removeFile = () => {
    setFile(null)
    setTaskId(null)
    setStatus(null)
    setProgress(0)
    setCurrentStage(0)
    setLogs([])
    setResults(null)
    setCompletedStages([])
  }

  const startScan = async () => {
    if (!file) return

    isCancelledRef.current = false
    if (pollTimeoutRef.current) {
      clearTimeout(pollTimeoutRef.current)
    }

    setTaskId(null)
    setStatus('uploading')
    setProgress(0)
    setCurrentStage(0)
    setLogs([])
    setResults(null)
    setCompletedStages([])

    try {
      addLog('Uploading file...', 'info')
      const uploadRes = await uploadFile(file)
      const { file_id, sha256, task_id } = uploadRes.data
      setTaskId(task_id)

      addLog(`File uploaded: ${file.name} (${sha256.slice(0, 16)}...)`, 'success')
      addLog('Starting analysis pipeline...', 'info')

      // Poll for status using the task_id from the upload response

      // Poll for status
      pollStatus(task_id, file_id)
    } catch (err) {
      addLog(`Upload failed: ${err.message}`, 'error')
      setStatus('error')
    }
  }

  const cancelScan = () => {
    isCancelledRef.current = true
    if (pollTimeoutRef.current) {
      clearTimeout(pollTimeoutRef.current)
    }
    setStatus('cancelled')
    addLog('Scan cancelled by user.', 'error')
  }

  const pollStatus = async (taskId, fileId) => {
    setStatus('analyzing')

    const poll = async () => {
      if (isCancelledRef.current) return

      try {
        const res = await getStatus(taskId)
        if (isCancelledRef.current) return

        const { state, result, progress: taskProgress } = res.data

        if (taskProgress?.stage) {
          let stageId = taskProgress.stage
          if (stageId === 'static_analysis') stageId = 'static'
          if (stageId === 'graph_update' || stageId === 'saving') stageId = 'graph'

          const stageIndex = STAGES.findIndex(s => s.id === stageId)
          if (stageIndex >= 0) {
            setCurrentStage(stageIndex)
            const priorCompleted = STAGES.slice(0, stageIndex).map(s => s.id)
            setCompletedStages(prev => [...new Set([...prev, ...priorCompleted])])
            if (stageIndex !== currentStage) {
              addLog(`Executing Stage ${stageIndex + 1}/${STAGES.length}: ${STAGES[stageIndex]?.label || stageId}`, 'info')
            }
          }
        }

        if (taskProgress?.progress) {
          setProgress(taskProgress.progress)
        }

        if (state === 'SUCCESS' || state === 'COMPLETED') {
          setStatus('completed')
          setProgress(100)
          setCompletedStages(STAGES.map(s => s.id))

          let resData = result
          if (typeof resData === 'string') {
            try { resData = JSON.parse(resData) } catch (e) {}
          }
          if (resData?.result && typeof resData.result === 'object') {
            resData = { ...resData, ...resData.result }
          }

          const finalResult = resData || { file_id: fileId, threat_score: { score: 0, severity: 'LOW' } }
          setResults(finalResult)

          const score = finalResult.threat_score?.score ?? finalResult.score ?? 0
          const severity = finalResult.threat_score?.severity ?? finalResult.severity ?? 'COMPLETED'
          addLog(`Analysis complete! Threat Score: ${score}/10 (${severity})`, 'success')
        } else if (state === 'FAILURE' || state === 'FAILED') {
          setStatus('error')
          addLog(`Analysis failed: ${result?.error || 'Unknown error'}`, 'error')
        } else {
          pollTimeoutRef.current = setTimeout(poll, 2000)
        }
      } catch (err) {
        if (!isCancelledRef.current) {
          addLog(`Status check failed: ${err.message}`, 'error')
          pollTimeoutRef.current = setTimeout(poll, 5000)
        }
      }
    }

    poll()
  }

  const handleAction = (action, data) => {
    const targetFileId = data?.file_id || data?.result?.file_id
    if (action === 'view') {
      if (targetFileId) {
        navigate(`/report/${targetFileId}`)
      } else {
        navigate('/report')
      }
    } else if (action === 'graph') {
      if (targetFileId) {
        navigate(`/graph?file=${targetFileId}`)
      } else {
        navigate('/graph')
      }
    } else if (action === 'soar') {
      navigate('/dashboard')
    }
  }

  return (
    <div className="max-w-5xl mx-auto space-y-6 animate-fade-in">
      {/* Header */}
      <div>
        <h1 className="text-3xl font-bold text-[var(--text-primary)]">Upload & Scan</h1>
        <p className="text-[var(--text-muted)]">Submit a file for automated malware analysis</p>
      </div>

      {/* File Drop Zone */}
      <div
        className={clsx(
          'relative border-2 border-dashed rounded-2xl p-8 lg:p-12 text-center transition-all',
          dragging ? 'border-[var(--accent)] bg-[var(--accent)]/5' : 'border-[var(--border)] hover:border-[var(--accent)]/50',
          file && 'border-[var(--safe)] bg-[var(--safe)]/5'
        )}
        onDragOver={handleDrag}
        onDragLeave={handleDrag}
        onDrop={handleDrop}
        onClick={() => !file && document.getElementById('file-input')?.click()}
      >
        <input
          id="file-input"
          type="file"
          accept=".exe,.dll,.bin,.ps1,.xlsm,.pdf,.zip,.apk,.xls,.xlsx,.img,.jpg,.jpeg,.png,.log,.txt,.pcap,.pcapng,.csv,.json,.xml,.yaml,.yml,.apks,.xapk"
          onChange={handleFileSelect}
          className="hidden"
          disabled={!!file}
        />

        {file ? (
          <div className="flex flex-col items-center gap-4">
            <div className="flex items-center gap-4 p-4 bg-[var(--bg-tertiary)] rounded-xl border border-[var(--border)] w-full max-w-md">
              <div className="w-16 h-16 rounded-xl bg-[var(--safe)]/10 flex items-center justify-center flex-shrink-0">
                <FileText className="w-8 h-8 text-[var(--safe)]" />
              </div>
              <div className="flex-1 text-left min-w-0">
                <p className="font-medium text-[var(--text-primary)] truncate">{file.name}</p>
                <p className="text-sm text-[var(--text-muted)]">{file.size < 1024 ? `${file.size} Bytes` : file.size < 1024 * 1024 ? `${(file.size / 1024).toFixed(1)} KB` : `${(file.size / (1024 * 1024)).toFixed(2)} MB`} • {file.type || 'Unknown type'}</p>
              </div>
              <button onClick={removeFile} className="p-2 rounded-lg hover:bg-[var(--border)] text-[var(--text-muted)]">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="flex items-center justify-center gap-4 text-sm text-[var(--text-muted)]">
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={config.static} onChange={e => setConfig({ ...config, static: e.target.checked })} className="rounded border-[var(--border)]" />
                Static
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={config.yara} onChange={e => setConfig({ ...config, yara: e.target.checked })} className="rounded border-[var(--border)]" />
                YARA
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={config.virustotal} onChange={e => setConfig({ ...config, virustotal: e.target.checked })} className="rounded border-[var(--border)]" />
                VirusTotal
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={config.abuseipdb} onChange={e => setConfig({ ...config, abuseipdb: e.target.checked })} className="rounded border-[var(--border)]" />
                AbuseIPDB
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={config.urlhaus} onChange={e => setConfig({ ...config, urlhaus: e.target.checked })} className="rounded border-[var(--border)]" />
                URLhaus
              </label>
            </div>
          </div>
        ) : (
          <div>
            <UploadIcon className="w-16 h-16 text-[var(--text-muted)] mx-auto mb-4" />
            <p className="text-lg text-[var(--text-primary)] mb-2">Drag & drop a file here, or click to browse</p>
            <p className="text-sm text-[var(--text-muted)]">Supported: .exe, .dll, .bin, .ps1, .xlsm, .pdf, .zip, .apk, .xls, .img, .jpg, .log, .txt, .pcap, .json, .xml, .yaml, and more (max 50MB)</p>
          </div>
        )}
      </div>

      {/* Scan Config */}
      {file && (
        <div className="card">
          <h3 className="font-semibold text-[var(--text-primary)] mb-4 flex items-center gap-2">
            <Settings className="w-5 h-5 text-[var(--accent)]" />
            Scan Configuration
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { key: 'static', label: 'Static Analysis', desc: 'PE/APK parsing, entropy, strings', icon: FileText },
              { key: 'yara', label: 'YARA Scanning', desc: '4000+ malware rules', icon: FileText },
              { key: 'virustotal', label: 'VirusTotal', desc: 'Hash/IP/domain reputation', icon: Shield },
              { key: 'abuseipdb', label: 'AbuseIPDB', desc: 'IP abuse confidence', icon: AlertCircle },
              { key: 'urlhaus', label: 'URLhaus', desc: 'Malicious URL detection', icon: Network },
              { key: 'sandbox', label: 'Sandbox (Phase 2)', desc: 'Dynamic behavior analysis', icon: Zap, disabled: true },
              { key: 'memory', label: 'Memory (Phase 2)', desc: 'Volatility memory forensics', icon: Zap, disabled: true },
            ].map(opt => (
              <label
                key={opt.key}
                className={clsx(
                  'flex items-start gap-3 p-4 rounded-xl border transition-all cursor-pointer',
                  config[opt.key] ? 'border-[var(--accent)]/30 bg-[var(--accent)]/5' : 'border-[var(--border)] hover:border-[var(--accent)]/20',
                  opt.disabled && 'opacity-50 cursor-not-allowed'
                )}
              >
                <input
                  type="checkbox"
                  checked={config[opt.key]}
                  onChange={e => !opt.disabled && setConfig({ ...config, [opt.key]: e.target.checked })}
                  disabled={opt.disabled}
                  className="mt-1 w-4 h-4 rounded border-[var(--border)] text-[var(--accent)] focus:ring-[var(--accent)]"
                />
                <div>
                  <div className="flex items-center gap-2">
                    <opt.icon className="w-5 h-5 text-[var(--accent)]" />
                    <span className="font-medium text-[var(--text-primary)]">{opt.label}</span>
                    {opt.disabled && <span className="badge badge-info text-xs">Phase 2</span>}
                  </div>
                  <p className="text-xs text-[var(--text-muted)] mt-1">{opt.desc}</p>
                </div>
              </label>
            ))}
          </div>
        </div>
      )}

      {/* Start Button */}
      {file && !taskId && (
        <div className="flex justify-center">
          <button
            onClick={startScan}
            className="btn btn-primary px-12 py-4 text-lg"
            disabled={status === 'uploading'}
          >
            <Loader2 className={clsx('w-5 h-5', status === 'uploading' && 'animate-spin')} />
            {status === 'uploading' ? 'Uploading...' : 'Start Analysis'}
          </button>
        </div>
      )}

      {/* Analysis Progress */}
      {taskId && (
        <div className="space-y-6 animate-fade-in">
          {/* Enhanced 6-Stage Pipeline Bar */}
          <PipelineBar
            currentStage={STAGES[currentStage]?.id}
            completedStages={completedStages}
            stageProgress={{ [STAGES[currentStage]?.id]: progress }}
            latestLog={logs.length > 0 ? logs[logs.length - 1].message : ''}
          />

          {/* Live Log */}
          <div className="card">
            <LiveLog logs={logs} />
          </div>

          {/* Dynamic Cancel Scan Button during scan */}
          {(status === 'uploading' || status === 'analyzing') && (
            <div className="flex justify-center pt-2">
              <button
                onClick={cancelScan}
                className="btn bg-[var(--danger)]/10 text-[var(--danger)] border border-[var(--danger)]/30 hover:bg-[var(--danger)]/20 transition-all flex items-center gap-2 px-6 py-2.5 rounded-xl font-medium"
              >
                <XCircle className="w-5 h-5 text-[var(--danger)]" />
                Cancel Scan
              </button>
            </div>
          )}

          {/* Cancelled Banner */}
          {status === 'cancelled' && (
            <div className="card border-[var(--danger)]/30 bg-[var(--danger)]/5 text-center py-6 space-y-4">
              <div className="flex items-center justify-center gap-2 text-[var(--danger)] font-semibold text-lg">
                <AlertCircle className="w-6 h-6" />
                Analysis Cancelled
              </div>
              <p className="text-sm text-[var(--text-muted)]">The scan was stopped by user request.</p>
              <div className="flex justify-center gap-3">
                <button onClick={startScan} className="btn btn-primary flex items-center gap-2">
                  <RefreshCw className="w-4 h-4" />
                  Rescan
                </button>
                <button onClick={removeFile} className="btn btn-secondary flex items-center gap-2">
                  <PlusCircle className="w-4 h-4" />
                  New Scan
                </button>
              </div>
            </div>
          )}

          {/* Preliminary Results / Complete Analysis */}
          {(status === 'completed' || results) && (
            <div className="card border-[var(--safe)]/30 bg-[var(--safe)]/5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-semibold text-[var(--safe)] flex items-center gap-2">
                  <CheckCircle className="w-5 h-5" />
                  Analysis Complete
                </h3>
                <span className={clsx('badge',
                  (results?.threat_score?.severity === 'CRITICAL' || results?.severity === 'CRITICAL') && 'badge-critical',
                  (results?.threat_score?.severity === 'HIGH' || results?.severity === 'HIGH') && 'badge-high',
                  (results?.threat_score?.severity === 'MEDIUM' || results?.severity === 'MEDIUM') && 'badge-medium',
                  (results?.threat_score?.severity === 'LOW' || results?.severity === 'LOW') && 'badge-low'
                )}>
                  {results?.threat_score?.severity || results?.severity || 'COMPLETED'}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
                <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
                  <p className="text-sm text-[var(--text-muted)]">Threat Score</p>
                  <p className="text-3xl font-bold text-[var(--accent)]">
                    {results?.threat_score?.score ?? results?.score ?? 0}/10
                  </p>
                </div>
                <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
                  <p className="text-sm text-[var(--text-muted)]">YARA Matches</p>
                  <p className="text-3xl font-bold text-[var(--warning)]">
                    {results?.yara_matches?.length ?? results?.result?.summary?.yara_matches_count ?? 0}
                  </p>
                </div>
                <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
                  <p className="text-sm text-[var(--text-muted)]">IOCs Found</p>
                  <p className="text-3xl font-bold text-[var(--accent)]">
                    {results?.iocs_count ?? 
                      ((results?.result?.summary?.ipv4_count || 0) +
                       (results?.result?.summary?.domain_count || 0) +
                       (results?.result?.summary?.url_count || 0))}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap gap-3 pt-3 border-t border-[var(--border)] mt-4">
                <button onClick={() => handleAction('view', results)} className="btn btn-primary">
                  <Eye className="w-4 h-4" />
                  View Full Report
                </button>
                <button onClick={() => handleAction('graph', results)} className="btn btn-secondary">
                  <Network className="w-4 h-4" />
                  View Threat Graph
                </button>
                <button onClick={() => handleAction('soar', results)} className="btn btn-secondary">
                  <Zap className="w-4 h-4" />
                  Trigger SOAR
                </button>
                <button onClick={startScan} className="btn btn-secondary text-[var(--accent)] border-[var(--accent)]/30 hover:bg-[var(--accent)]/10">
                  <RefreshCw className="w-4 h-4" />
                  Rescan
                </button>
                <button onClick={removeFile} className="btn btn-secondary text-[var(--text-primary)] hover:bg-[var(--border)]">
                  <PlusCircle className="w-4 h-4" />
                  New Scan
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}