import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { FileText, Search, Filter, RefreshCw, X } from 'lucide-react'
import clsx from 'clsx'
import { getRecentScans } from '../api/threatforge'
import { ThreatTable } from '../components/UIComponents'

export function Reports() {
  const navigate = useNavigate()
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [searchTerm, setSearchTerm] = useState('')
  const [selectedSeverity, setSelectedSeverity] = useState('ALL')
  const [showFilterDropdown, setShowFilterDropdown] = useState(false)

  useEffect(() => {
    loadReports()
  }, [])

  const loadReports = async () => {
    setLoading(true)
    try {
      const res = await getRecentScans(1000)
      if (res.data && res.data.scans) {
        setReports(res.data.scans)
      } else {
        throw new Error('No scans found')
      }
    } catch (e) {
      console.error('Failed to load reports:', e)
    } finally {
      setLoading(false)
    }
  }

  const filteredReports = reports.filter(scan => {
    const term = searchTerm.toLowerCase().trim()
    const matchesSearch = !term ||
      scan.filename?.toLowerCase().includes(term) ||
      scan.sha256?.toLowerCase().includes(term) ||
      scan.file_id?.toLowerCase().includes(term) ||
      scan.severity?.toLowerCase().includes(term) ||
      String(scan.score).includes(term)

    const matchesSeverity = selectedSeverity === 'ALL' || scan.severity === selectedSeverity

    return matchesSearch && matchesSeverity
  })

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-8">
        <div>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">All Reports</h1>
          <p className="text-[var(--text-muted)]">Historical malware analysis reports</p>
        </div>
        <div className="flex items-center gap-3">
          <button className="btn btn-secondary" onClick={loadReports} disabled={loading}>
            <RefreshCw className={clsx('w-4 h-4', loading && 'animate-spin')} />
            Refresh
          </button>
        </div>
      </div>

      <div className="card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
          <div className="flex items-center gap-2">
            <h3 className="font-semibold text-[var(--text-primary)]">Analysis History</h3>
            <span className="text-xs px-2 py-0.5 rounded-full bg-[var(--bg-tertiary)] text-[var(--text-muted)] border border-[var(--border)] font-mono">
              {filteredReports.length} / {reports.length}
            </span>
          </div>
          <div className="flex items-center gap-2">
            {/* Real-time Search Input */}
            <div className="relative flex-1 sm:w-64">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search filename, hash, score..."
                className="w-full pl-9 pr-8 py-1.5 text-sm rounded-lg bg-[var(--bg-primary)] border border-[var(--border)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
              />
              {searchTerm && (
                <button
                  onClick={() => setSearchTerm('')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {/* Severity Filter Dropdown */}
            <div className="relative">
              <button
                onClick={() => setShowFilterDropdown(!showFilterDropdown)}
                className={clsx(
                  'p-1.5 rounded-lg border text-sm flex items-center gap-1.5 transition-colors',
                  selectedSeverity !== 'ALL'
                    ? 'border-[var(--accent)] text-[var(--accent)] bg-[var(--accent)]/10'
                    : 'border-[var(--border)] hover:bg-[var(--bg-primary)] text-[var(--text-muted)]'
                )}
                title="Filter by severity"
              >
                <Filter className="w-4 h-4" />
                {selectedSeverity !== 'ALL' && (
                  <span className="text-xs font-semibold">{selectedSeverity}</span>
                )}
              </button>

              {showFilterDropdown && (
                <div className="absolute right-0 top-full mt-2 p-2 bg-[var(--bg-card)] border border-[var(--border)] rounded-xl shadow-xl z-20 min-w-[150px]">
                  <div className="text-xs font-semibold text-[var(--text-muted)] px-2 py-1 border-b border-[var(--border)] mb-1">
                    Filter Severity
                  </div>
                  {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
                    <button
                      key={sev}
                      onClick={() => {
                        setSelectedSeverity(sev)
                        setShowFilterDropdown(false)
                      }}
                      className={clsx(
                        'w-full text-left px-2 py-1.5 text-xs rounded-lg transition-colors flex items-center justify-between',
                        selectedSeverity === sev
                          ? 'bg-[var(--accent)]/15 text-[var(--accent)] font-semibold'
                          : 'text-[var(--text-primary)] hover:bg-[var(--bg-tertiary)]'
                      )}
                    >
                      {sev}
                      {sev === 'CRITICAL' && <span className="w-2 h-2 rounded-full bg-[var(--critical)]" />}
                      {sev === 'HIGH' && <span className="w-2 h-2 rounded-full bg-[var(--warning)]" />}
                      {sev === 'LOW' && <span className="w-2 h-2 rounded-full bg-[var(--safe)]" />}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
        
        {loading ? (
          <div className="flex justify-center p-8">
            <RefreshCw className="w-6 h-6 animate-spin text-[var(--accent)]" />
          </div>
        ) : (
          <ThreatTable 
            scans={filteredReports} 
            onAction={(action, scan) => {
              if (action === 'view') navigate(`/report/${scan.file_id}`)
              if (action === 'graph') navigate(`/graph?file=${scan.file_id}`)
            }}
          />
        )}
      </div>
    </div>
  )
}
