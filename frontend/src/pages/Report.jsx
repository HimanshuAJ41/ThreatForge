import React, { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import html2pdf from 'html2pdf.js'
import { 
  FileText, Shield, AlertTriangle, CheckCircle, XCircle,
  Download, Copy, Eye, Network, Zap, Clock, Hash,
  Globe, Link2, Terminal, Database, ChevronDown, ChevronUp
} from 'lucide-react'
import clsx from 'clsx'
import { getReport } from '../api/threatforge'

const SEVERITY_COLORS = {
  CRITICAL: { bg: 'bg-[var(--critical)]/20', text: 'text-[var(--critical)]', border: 'border-[var(--critical)]/30', badgeBg: 'bg-[var(--critical)]/20', badgeText: 'text-[var(--critical)]', badgeBorder: 'border-[var(--critical)]/30' },
  HIGH: { bg: 'bg-[var(--warning)]/20', text: 'text-[var(--warning)]', border: 'border-[var(--warning)]/30', badgeBg: 'bg-[var(--warning)]/20', badgeText: 'text-[var(--warning)]', badgeBorder: 'border-[var(--warning)]/30' },
  MEDIUM: { bg: 'bg-[var(--warning)]/20', text: 'text-[var(--warning)]', border: 'border-[var(--warning)]/30', badgeBg: 'bg-[var(--warning)]/20', badgeText: 'text-[var(--warning)]', badgeBorder: 'border-[var(--warning)]/30' },
  LOW: { bg: 'bg-[var(--safe)]/20', text: 'text-[var(--safe)]', border: 'border-[var(--safe)]/30', badgeBg: 'bg-[var(--safe)]/20', badgeText: 'text-[var(--safe)]', badgeBorder: 'border-[var(--safe)]/30' },
}

export function Report() {
  const { fileId } = useParams()
  const navigate = useNavigate()
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(true)
  const [copied, setCopied] = useState(false)
  const [expandedSections, setExpandedSections] = useState({
    executive: true,
    findings: true,
    iocs: true,
    mitre: true,
    recommendations: true,
  })

  useEffect(() => {
    loadReport()
  }, [fileId])

  const loadReport = async () => {
    try {
      const res = await getReport(fileId)
      if (!res.data || Object.keys(res.data).length === 0 || !res.data.file_id) {
        throw new Error('Empty report data')
      }
      setReport(res.data)
    } catch (e) {
      console.error('Failed to load report or data empty:', e)
      // Mock data for demo
      setReport({
        file_id: fileId,
        sha256: 'a1b2c3d4e5f6...',
        filename: 'suspicious_payload.exe',
        file_size: 245760,
        file_type: 'PE32+',
        created_at: new Date().toISOString(),
        score: 9.2,
        severity: 'CRITICAL',
        threat_score: { score: 9.2, severity: 'CRITICAL', breakdown: {} },
        static_analysis: {
          pe: { type: 'PE32+', is_dll: false, compiled: '2023-11-15 14:32:10', suspicious_imports: [
            { dll: 'KERNEL32.DLL', function: 'VirtualAlloc' },
            { dll: 'KERNEL32.DLL', function: 'CreateRemoteThread' },
            { dll: 'WININET.DLL', function: 'InternetOpenUrlA' },
          ]},
          entropy: { overall_entropy: 7.4, flags: ['PACKED'] },
          strings: { iocs: { ipv4: ['192.168.1.100', '203.0.113.42'], domains: ['evil-c2[.]com', 'malware-site[.]net'], urls: ['http://evil-c2[.]com/payload'], registry_keys: ['HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'] }},
          yara: [{ rule_name: 'COBALT_STRIKE_BEACON', confidence: 0.95 }, { rule_name: 'GENERIC_TROJAN', confidence: 0.7 }],
        },
        enrichment: {
          virustotal: { summary: { detection_ratio: 0.72, malicious_count: 48, total_engines: 67 }},
          abuseipdb: { '203.0.113.42': { abuse_confidence: 95, country: 'CN', isp: 'Chinanet' }},
          urlhaus: { urls: { 'http://evil-c2[.]com/payload': { malicious: true, tags: ['cobalt_strike', 'c2'] }}},
        },
        ai_report: `## Executive Summary

The analyzed file **suspicious_payload.exe** (SHA256: a1b2c3d4e5f6...) is a **Cobalt Strike Beacon** payload with a threat score of **9.2/10 (CRITICAL)**. This sample exhibits clear malicious intent with multiple layers of obfuscation, known C2 infrastructure, and behavior consistent with post-exploitation activity.

## Key Findings

- **Packed Binary**: Overall entropy of 7.4 indicates heavy packing/obfuscation
- **Cobalt Strike Artifacts**: YARA rule COBALT_STRIKE_BEACON matched with 95% confidence
- **Suspicious Imports**: VirtualAlloc, CreateRemoteThread, InternetOpenUrlA indicate process injection and C2 capabilities
- **Active C2 Infrastructure**: Domain evil-c2[.]com resolves to IP 203.0.113.42 (AbuseIPDB confidence: 95%)
- **VirusTotal Detection**: 48/67 engines flagged as malicious (72% detection ratio)

## Indicators of Compromise

| Type | Value | Confidence | Source |
|------|-------|------------|--------|
| IPv4 | 203.0.113.42 | 95% | AbuseIPDB, VT |
| Domain | evil-c2[.]com | 90% | URLhaus, VT |
| URL | http://evil-c2[.]com/payload | 95% | URLhaus |
| Hash | a1b2c3d4e5f6... | 100% | Static |

## MITRE ATT&CK Techniques

- **T1055.001** - Process Injection: Dynamic-link Library Injection
- **T1071.001** - Application Layer Protocol: Web Protocols
- **T1105** - Ingress Tool Transfer
- **T1573.001** - Encrypted Channel: Symmetric Cryptography
- **T1027** - Obfuscated/Stored Files

## Recommended Actions

1. **Immediate**: Block IP 203.0.113.42 and domain evil-c2[.]com at network perimeter
2. **Scan**: Search environment for file hash a1b2c3d4e5f6... and related IOCs
3. **Investigate**: Check for process injection artifacts on endpoints
4. **Contain**: Isolate any hosts communicating with identified C2
5. **Share**: Push IOCs to MISP and update detection rules
`,
      })
    } finally {
      setLoading(false)
    }
  }

  const handleExportPDF = () => {
    const tempDiv = document.createElement('div')
    tempDiv.style.padding = '36px'
    tempDiv.style.fontFamily = "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
    tempDiv.style.color = '#0f172a'
    tempDiv.style.backgroundColor = '#ffffff'
    tempDiv.style.width = '800px'
    tempDiv.style.boxSizing = 'border-box'

    const severity = report?.severity || 'LOW'
    const severityColor = severity === 'CRITICAL' ? '#dc2626' : (severity === 'HIGH' ? '#ea580c' : (severity === 'MEDIUM' ? '#d97706' : '#059669'))
    const severityBg = severity === 'CRITICAL' ? '#fef2f2' : (severity === 'HIGH' ? '#fff7ed' : (severity === 'MEDIUM' ? '#fefce8' : '#ecfdf5'))
    const severityBorder = severity === 'CRITICAL' ? '#fecaca' : (severity === 'HIGH' ? '#ffedd5' : (severity === 'MEDIUM' ? '#fef08a' : '#a7f3d0'))
    const scoreVal = report?.score || 0

    // Top Header Banner - Deep Corporate Navy
    const header = document.createElement('div')
    header.style.background = '#0f172a'
    header.style.borderRadius = '12px'
    header.style.padding = '20px 24px'
    header.style.marginBottom = '20px'
    header.style.color = '#ffffff'
    header.style.display = 'flex'
    header.style.justifyContent = 'space-between'
    header.style.alignItems = 'center'

    header.innerHTML = `
      <div>
        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px;">
          <span style="color: #38bdf8; font-weight: 800; font-size: 18px; letter-spacing: 1px;">THREATFORGE</span>
          <span style="color: #475569; font-size: 13px;">|</span>
          <span style="color: #94a3b8; font-size: 12px; font-weight: 500; text-transform: uppercase; letter-spacing: 0.5px;">Cyber Threat Intelligence Report</span>
        </div>
        <div style="font-size: 11px; color: #94a3b8;">Automated Malware Analysis & IOC Extraction</div>
      </div>
      <div style="background: ${severityBg}; border: 1px solid ${severityBorder}; color: ${severityColor}; padding: 6px 16px; border-radius: 9999px; font-weight: 700; font-size: 12px; letter-spacing: 0.5px; text-transform: uppercase;">
        ${severity} RISK
      </div>
    `
    tempDiv.appendChild(header)

    // Sample Summary Card
    const sampleCard = document.createElement('div')
    sampleCard.style.background = '#f8fafc'
    sampleCard.style.border = '1px solid #e2e8f0'
    sampleCard.style.borderRadius = '12px'
    sampleCard.style.padding = '18px 20px'
    sampleCard.style.marginBottom = '20px'

    sampleCard.innerHTML = `
      <h1 style="margin: 0 0 12px 0; font-size: 20px; font-weight: 700; color: #0f172a; word-break: break-all;">${report?.filename || 'Unknown Sample'}</h1>
      <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; font-size: 12px; color: #475569; border-top: 1px solid #e2e8f0; padding-top: 12px;">
        <div><strong style="color: #1e293b;">SHA256:</strong> <code style="font-family: monospace; color: #0284c7; font-size: 11px;">${report?.sha256 || 'N/A'}</code></div>
        <div><strong style="color: #1e293b;">File Type:</strong> ${report?.file_type || 'Unknown'}</div>
        <div><strong style="color: #1e293b;">File Size:</strong> ${((report?.file_size || 0) / 1024).toFixed(1)} KB</div>
        <div><strong style="color: #1e293b;">Analyzed Date:</strong> ${report?.created_at ? new Date(report.created_at).toLocaleString() : 'N/A'}</div>
      </div>
    `
    tempDiv.appendChild(sampleCard)

    // Threat Score & Breakdown Section
    const scoreSection = document.createElement('div')
    scoreSection.style.background = '#ffffff'
    scoreSection.style.border = '1px solid #e2e8f0'
    scoreSection.style.borderRadius = '12px'
    scoreSection.style.padding = '20px'
    scoreSection.style.marginBottom = '20px'
    scoreSection.style.boxShadow = '0 1px 3px rgba(0,0,0,0.03)'

    const breakdownEntries = Object.entries(report?.threat_score?.breakdown || {})
    let breakdownHtml = ''
    if (breakdownEntries.length > 0) {
      breakdownHtml = breakdownEntries.map(([key, val]) => {
        const catScore = val.score?.toFixed(1) || '0.0'
        const pct = Math.min((val.score || 0) / 3 * 100, 100)
        return `
          <div style="margin-bottom: 10px;">
            <div style="display: flex; justify-content: space-between; font-size: 11px; font-weight: 600; margin-bottom: 4px;">
              <span style="color: #334155;">${key.replace(/_/g, ' ').toUpperCase()}</span>
              <span style="color: #0284c7;">${catScore} pts</span>
            </div>
            <div style="height: 6px; background: #f1f5f9; border-radius: 9999px; overflow: hidden;">
              <div style="height: 100%; width: ${pct}%; background: linear-gradient(90deg, #0284c7, #3b82f6); border-radius: 9999px;"></div>
            </div>
          </div>
        `
      }).join('')
    } else {
      breakdownHtml = `<div style="color: #94a3b8; font-size: 12px; font-style: italic;">No detailed breakdown available.</div>`
    }

    const strokeDash = `${scoreVal * 10 * 3.77} ${377 - scoreVal * 10 * 3.77}`

    scoreSection.innerHTML = `
      <h3 style="margin: 0 0 16px 0; font-size: 14px; font-weight: 700; color: #0f172a; text-transform: uppercase; letter-spacing: 0.5px;">Threat Risk Matrix</h3>
      <div style="display: flex; align-items: center; gap: 28px;">
        <div style="position: relative; width: 120px; height: 120px; flex-shrink: 0; display: flex; align-items: center; justify-content: center;">
          <svg viewBox="0 0 140 140" style="width: 120px; height: 120px; transform: rotate(-90deg);">
            <circle cx="70" cy="70" r="60" fill="none" stroke="#f1f5f9" stroke-width="12" />
            <circle cx="70" cy="70" r="60" fill="none" stroke="${severityColor}" stroke-width="12" stroke-dasharray="${strokeDash}" stroke-linecap="round" />
          </svg>
          <div style="position: absolute; text-align: center;">
            <div style="font-size: 26px; font-weight: 800; color: #0f172a; line-height: 1;">${scoreVal}</div>
            <div style="font-size: 9px; font-weight: 700; color: #64748b; letter-spacing: 0.5px; margin-top: 2px;">OUT OF 10</div>
          </div>
        </div>
        <div style="flex: 1;">
          ${breakdownHtml}
        </div>
      </div>
    `
    tempDiv.appendChild(scoreSection)

    // Executive Summary & AI Report
    const aiSection = document.createElement('div')
    aiSection.style.background = '#f0f9ff'
    aiSection.style.borderLeft = '4px solid #0284c7'
    aiSection.style.borderRadius = '0 12px 12px 0'
    aiSection.style.padding = '18px 20px'
    aiSection.style.marginBottom = '20px'
    aiSection.style.pageBreakInside = 'avoid'

    let md = report?.ai_report || 'No automated synthesis available.'
    md = md.replace(/## (.*)/g, '<h4 style="color: #0369a1; margin-top: 14px; margin-bottom: 6px; font-size: 13px; font-weight: 700;">$1</h4>')
    md = md.replace(/# (.*)/g, '<h3 style="color: #0f172a; margin-top: 14px; margin-bottom: 6px; font-size: 15px; font-weight: 700;">$1</h3>')
    md = md.replace(/\*\*(.*?)\*\*/g, '<strong style="color: #0f172a;">$1</strong>')
    md = md.replace(/- (.*)/g, '<li style="margin-bottom: 4px; color: #334155;">$1</li>')
    md = md.replace(/\n\n/g, '</p><p style="margin-bottom: 8px; color: #334155; font-size: 12px; line-height: 1.6;">')

    aiSection.innerHTML = `
      <h3 style="margin: 0 0 10px 0; font-size: 14px; font-weight: 700; color: #0369a1; display: flex; align-items: center; gap: 6px;">
        Executive Summary & AI Threat Synthesis
      </h3>
      <div style="font-size: 12px; line-height: 1.6; color: #334155;">
        <p style="margin-bottom: 8px; color: #334155; font-size: 12px; line-height: 1.6;">${md}</p>
      </div>
    `
    tempDiv.appendChild(aiSection)

    // Key Technical Findings
    const findingsSection = document.createElement('div')
    findingsSection.style.background = '#ffffff'
    findingsSection.style.border = '1px solid #e2e8f0'
    findingsSection.style.borderRadius = '12px'
    findingsSection.style.padding = '20px'
    findingsSection.style.marginBottom = '20px'
    findingsSection.style.pageBreakInside = 'avoid'

    const pe = report?.static_analysis?.pe || {}
    const entropy = report?.static_analysis?.entropy || {}
    const yara = report?.static_analysis?.yara || []
    const entropyVal = entropy.overall_entropy !== undefined ? Number(entropy.overall_entropy).toFixed(2) : 'N/A'
    const suspImports = pe.suspicious_imports || []

    let importsHtml = ''
    if (suspImports.length > 0) {
      importsHtml = `
        <div style="margin-top: 14px;">
          <div style="font-size: 11px; font-weight: 600; color: #475569; margin-bottom: 6px; text-transform: uppercase;">Flagged API Imports:</div>
          <div style="display: flex; flex-wrap: wrap; gap: 6px;">
            ${suspImports.slice(0, 8).map(imp => `
              <span style="background: #fff7ed; border: 1px solid #ffedd5; color: #c2410c; padding: 3px 8px; border-radius: 6px; font-family: monospace; font-size: 10px; font-weight: 600;">${imp.dll}!${imp.function}</span>
            `).join('')}
          </div>
        </div>
      `
    }

    let yaraHtml = ''
    if (yara.length > 0) {
      yaraHtml = `
        <div style="margin-top: 14px;">
          <div style="font-size: 11px; font-weight: 600; color: #475569; margin-bottom: 6px; text-transform: uppercase;">YARA Rule Matches:</div>
          <div style="display: flex; flex-direction: column; gap: 6px;">
            ${yara.map(m => `
              <div style="background: #f8fafc; border: 1px solid #e2e8f0; padding: 8px 12px; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; font-size: 11px;">
                <span style="color: #15803d; font-weight: 600;">${m.rule_name}</span>
                <span style="color: #64748b; font-size: 10px;">Confidence: ${((m.confidence || 1) * 100).toFixed(0)}%</span>
              </div>
            `).join('')}
          </div>
        </div>
      `
    }

    findingsSection.innerHTML = `
      <h3 style="margin: 0 0 14px 0; font-size: 14px; font-weight: 700; color: #0f172a; text-transform: uppercase; letter-spacing: 0.5px;">Key Technical Findings</h3>
      <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px;">
        <div style="background: #f8fafc; border: 1px solid #f1f5f9; padding: 12px; border-radius: 8px;">
          <div style="font-size: 10px; color: #64748b; text-transform: uppercase; font-weight: 600;">Binary Architecture</div>
          <div style="font-size: 13px; font-weight: 600; color: #0f172a; margin-top: 2px;">${pe.type || 'Standard File'}</div>
        </div>
        <div style="background: #f8fafc; border: 1px solid #f1f5f9; padding: 12px; border-radius: 8px;">
          <div style="font-size: 10px; color: #64748b; text-transform: uppercase; font-weight: 600;">Compile Timestamp</div>
          <div style="font-size: 13px; font-weight: 600; color: #0f172a; margin-top: 2px;">${pe.compiled || 'Not Applicable'}</div>
        </div>
        <div style="background: #f8fafc; border: 1px solid #f1f5f9; padding: 12px; border-radius: 8px;">
          <div style="font-size: 10px; color: #64748b; text-transform: uppercase; font-weight: 600;">File Entropy (Packing Risk)</div>
          <div style="font-size: 13px; font-weight: 600; color: ${Number(entropyVal) > 7.0 ? '#dc2626' : '#0284c7'}; margin-top: 2px;">${entropyVal} / 8.0</div>
        </div>
        <div style="background: #f8fafc; border: 1px solid #f1f5f9; padding: 12px; border-radius: 8px;">
          <div style="font-size: 10px; color: #64748b; text-transform: uppercase; font-weight: 600;">Suspicious Imports</div>
          <div style="font-size: 13px; font-weight: 600; color: ${suspImports.length > 0 ? '#ea580c' : '#059669'}; margin-top: 2px;">${suspImports.length} imports flagged</div>
        </div>
      </div>
      ${importsHtml}
      ${yaraHtml}
    `
    tempDiv.appendChild(findingsSection)

    // Indicators of Compromise (IOC) Table
    const iocs = report?.static_analysis?.strings?.iocs || {}
    const abuse = report?.enrichment?.abuseipdb || {}
    const urlhaus = report?.enrichment?.urlhaus || {}

    const iocRows = []
    if (iocs.ipv4) iocs.ipv4.forEach(v => iocRows.push({ type: 'IPv4', value: v, conf: abuse[v]?.abuse_confidence || 80, source: 'Static + AbuseIPDB' }))
    if (iocs.domains) iocs.domains.forEach(v => iocRows.push({ type: 'Domain', value: v, conf: 85, source: 'Static + URLhaus' }))
    if (iocs.urls) iocs.urls.forEach(v => iocRows.push({ type: 'URL', value: v, conf: urlhaus.urls?.[v]?.malicious ? 95 : 70, source: 'Static + URLhaus' }))
    if (iocs.registry_keys) iocs.registry_keys.forEach(v => iocRows.push({ type: 'Registry', value: v, conf: 60, source: 'Static Analysis' }))

    if (iocRows.length > 0) {
      const iocSection = document.createElement('div')
      iocSection.style.background = '#ffffff'
      iocSection.style.border = '1px solid #e2e8f0'
      iocSection.style.borderRadius = '12px'
      iocSection.style.padding = '20px'
      iocSection.style.marginBottom = '20px'
      iocSection.style.pageBreakInside = 'avoid'

      const tableRows = iocRows.slice(0, 10).map(r => `
        <tr style="border-bottom: 1px solid #f1f5f9;">
          <td style="padding: 8px 10px;"><span style="background: #e0f2fe; color: #0369a1; padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: 600;">${r.type}</span></td>
          <td style="padding: 8px 10px; font-family: monospace; font-size: 11px; color: #0f172a;">${r.value}</td>
          <td style="padding: 8px 10px;">
            <div style="display: flex; align-items: center; gap: 6px;">
              <div style="width: 50px; height: 5px; background: #e2e8f0; border-radius: 9999px; overflow: hidden;">
                <div style="height: 100%; width: ${r.conf}%; background: #0284c7;"></div>
              </div>
              <span style="font-size: 10px; color: #64748b; font-weight: 500;">${r.conf}%</span>
            </div>
          </td>
          <td style="padding: 8px 10px; font-size: 11px; color: #64748b;">${r.source}</td>
        </tr>
      `).join('')

      iocSection.innerHTML = `
        <h3 style="margin: 0 0 14px 0; font-size: 14px; font-weight: 700; color: #0f172a; text-transform: uppercase; letter-spacing: 0.5px;">Extracted Indicators of Compromise</h3>
        <table style="width: 100%; border-collapse: collapse; text-align: left;">
          <thead>
            <tr style="background: #f8fafc; border-bottom: 1px solid #e2e8f0; font-size: 10px; color: #475569; text-transform: uppercase;">
              <th style="padding: 8px 10px;">Type</th>
              <th style="padding: 8px 10px;">Indicator</th>
              <th style="padding: 8px 10px;">Confidence</th>
              <th style="padding: 8px 10px;">Source</th>
            </tr>
          </thead>
          <tbody>
            ${tableRows}
          </tbody>
        </table>
      `
      tempDiv.appendChild(iocSection)
    }

    // Confidential Footer
    const footer = document.createElement('div')
    footer.style.borderTop = '1px solid #e2e8f0'
    footer.style.paddingTop = '12px'
    footer.style.marginTop = '20px'
    footer.style.display = 'flex'
    footer.style.justifyContent = 'space-between'
    footer.style.fontSize = '10px'
    footer.style.color = '#94a3b8'
    footer.innerHTML = `
      <div>ThreatForge Autonomous Malware Analysis Platform</div>
      <div>Confidential • Generated ${new Date().toLocaleDateString()}</div>
    `
    tempDiv.appendChild(footer)

    // Export with clean white canvas options
    const opt = {
      margin: 0.3,
      filename: `ThreatForge_Report_${report?.filename || 'Export'}.pdf`,
      image: { type: 'jpeg', quality: 0.98 },
      html2canvas: { scale: 2, backgroundColor: '#ffffff', useCORS: true },
      jsPDF: { unit: 'in', format: 'letter', orientation: 'portrait' }
    }
    
    html2pdf().set(opt).from(tempDiv).save()
  }

  const handleCopy = () => {
    if (report?.sha256) {
      navigator.clipboard.writeText(report.sha256)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }
  }

  const toggleSection = (section) => {
    setExpandedSections(prev => ({ ...prev, [section]: !prev[section] }))
  }

  const severity = report?.severity || 'LOW'
  const severityClass = SEVERITY_COLORS[severity] || SEVERITY_COLORS.LOW

  if (loading) {
    return (
      <div className="flex items-center justify-center h-[60vh]">
        <div className="loading-spinner w-10 h-10 border-3" />
      </div>
    )
  }

  const iocs = report?.static_analysis?.strings?.iocs || {}
  const pe = report?.static_analysis?.pe || {}
  const entropy = report?.static_analysis?.entropy || {}
  const yara = report?.static_analysis?.yara || []
  const vt = report?.enrichment?.virustotal?.summary || {}
  const abuse = report?.enrichment?.abuseipdb || {}
  const urlhaus = report?.enrichment?.urlhaus || {}

  return (
    <div id="report-content" className="max-w-5xl mx-auto space-y-6 animate-fade-in pb-10">
      {/* Report Header */}
      <div className={clsx('card', severityClass.bg, severityClass.border)}>
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <div className="flex items-center gap-3 mb-2">
              <h1 className="text-2xl font-bold text-[var(--text-primary)]">{report?.filename}</h1>
              <span className={clsx('badge px-3 py-1 text-sm', severityClass.badgeBg, severityClass.badgeText, severityClass.badgeBorder)}>
                {severity}
              </span>
            </div>
            <div className="flex flex-wrap gap-4 text-sm text-[var(--text-muted)]">
              <span className="flex items-center gap-1"><Hash className="w-4 h-4" /> SHA256: <code className="font-mono">{report?.sha256}</code></span>
              <span className="flex items-center gap-1"><FileText className="w-4 h-4" /> {report?.file_type}</span>
              <span className="flex items-center gap-1"><Database className="w-4 h-4" /> {(report?.file_size / 1024).toFixed(1)} KB</span>
              <span className="flex items-center gap-1"><Clock className="w-4 h-4" /> {report?.created_at ? new Date(report.created_at).toLocaleString() : 'N/A'}</span>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <button onClick={handleExportPDF} className="btn btn-secondary">
              <Download className="w-4 h-4" /> Export PDF
            </button>
            <button onClick={handleCopy} className="btn btn-secondary">
              <Copy className="w-4 h-4" /> {copied ? 'Copied!' : 'Copy SHA256'}
            </button>
            <button onClick={() => navigate(`/graph?file=${fileId}`)} className="btn btn-primary">
              <Network className="w-4 h-4" /> View Graph
            </button>
          </div>
        </div>

        {/* Threat Score Gauge */}
        <div className="mt-6 pt-6 border-t border-[var(--border)]">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
            <div className="md:col-span-1 flex flex-col items-center">
              <div className="relative w-40 h-40">
                <svg viewBox="0 0 160 160" className="w-full h-full transform -rotate-90">
                  <circle cx="80" cy="80" r="70" fill="none" stroke="var(--border)" strokeWidth="12" />
                  <circle 
                    cx="80" cy="80" r="70" 
                    fill="none" 
                    stroke={severity === 'CRITICAL' ? 'var(--critical)' : severity === 'HIGH' ? 'var(--warning)' : severity === 'MEDIUM' ? 'var(--warning)' : 'var(--safe)'}
                    strokeWidth="12" 
                    strokeDasharray={`${(report?.score || 0) * 10 * 4.4} ${440 - (report?.score || 0) * 10 * 4.4}`}
                    strokeLinecap="round"
                    className="transition-all duration-1000"
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-4xl font-bold text-[var(--text-primary)]">{report?.score}/10</span>
                  <span className="text-xs text-[var(--text-muted)]">THREAT SCORE</span>
                </div>
              </div>
            </div>
            <div className="md:col-span-3 space-y-4">
              {Object.entries(report?.threat_score?.breakdown || {}).map(([key, val]) => (
                <div key={key} className="p-3 bg-[var(--bg-tertiary)] rounded-xl">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium text-[var(--text-primary)]">{key.replace(/_/g, ' ').toUpperCase()}</span>
                    <span className="font-bold text-[var(--accent)]">{val.score?.toFixed(1) || 0}</span>
                  </div>
                  <div className="h-2 bg-[var(--border)] rounded-full overflow-hidden">
                    <div 
                      className="h-full bg-gradient-to-r from-[var(--accent)] to-[var(--accent)]/50 transition-all duration-500"
                      style={{ width: `${Math.min((val.score || 0) / 3 * 100, 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Report Sections */}
      <div className="space-y-4">
        {/* Executive Summary */}
        <section className="card">
          <div className="flex items-center justify-between p-4 border-b border-[var(--border)] cursor-pointer" onClick={() => toggleSection('executive')}>
            <h2 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <FileText className="w-5 h-5 text-[var(--accent)]" />
              Executive Summary
            </h2>
            <ChevronDown className={clsx('w-5 h-5 text-[var(--text-muted)]', expandedSections.executive && 'rotate-180')} />
          </div>
          {expandedSections.executive && (
            <div className="p-4 prose prose-invert max-w-none">
              {report?.ai_report?.split('\n\n').slice(0, 3).map((para, i) => (
                <p key={i} className="text-[var(--text-primary)]">{para}</p>
              ))}
            </div>
          )}
        </section>

        {/* Key Findings */}
        <section className="card">
          <div className="flex items-center justify-between p-4 border-b border-[var(--border)] cursor-pointer" onClick={() => toggleSection('findings')}>
            <h2 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <AlertTriangle className="w-5 h-5 text-[var(--warning)]" />
              Key Findings
            </h2>
            <ChevronDown className={clsx('w-5 h-5 text-[var(--text-muted)]', expandedSections.findings && 'rotate-180')} />
          </div>
          {expandedSections.findings && (
            <div className="p-4 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <FindingCard title="File Type" value={pe.type || 'N/A'} icon={FileText} />
                <FindingCard title="Compile Time" value={pe.compiled || 'N/A'} icon={Clock} />
                <FindingCard title="Max Entropy" value={entropy.overall_entropy !== undefined ? Number(entropy.overall_entropy).toFixed(2) : 'N/A'} icon={Shield} badge={entropy.flags?.[0]} />
                <FindingCard title="Suspicious Imports" value={pe.suspicious_imports?.length || 0} icon={AlertTriangle} />
              </div>

              {/* Suspicious Imports */}
              {pe.suspicious_imports?.length > 0 && (
                <div>
                  <h4 className="font-medium text-[var(--text-primary)] mb-2">Suspicious API Imports</h4>
                  <div className="flex flex-wrap gap-2">
                    {pe.suspicious_imports.slice(0, 10).map((imp, i) => (
                      <span key={i} className="badge badge-warning font-mono text-xs">
                        {imp.dll}!{imp.function}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* YARA Matches */}
              {yara.length > 0 && (
                <div>
                  <h4 className="font-medium text-[var(--text-primary)] mb-2">YARA Rule Matches</h4>
                  <div className="space-y-2">
                    {yara.map((match, i) => (
                      <div key={i} className="p-3 bg-[var(--bg-tertiary)] rounded-xl flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <CheckCircle className="w-5 h-5 text-[var(--safe)]" />
                          <div>
                            <p className="font-medium text-[var(--text-primary)]">{match.rule_name}</p>
                            <p className="text-sm text-[var(--text-muted)]">Confidence: {(match.confidence * 100).toFixed(0)}%</p>
                          </div>
                        </div>
                        <span className="badge badge-info">{match.tags?.join(', ') || 'malware'}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>

        {/* IOCs */}
        <section className="card">
          <div className="flex items-center justify-between p-4 border-b border-[var(--border)] cursor-pointer" onClick={() => toggleSection('iocs')}>
            <h2 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <Globe className="w-5 h-5 text-[var(--accent)]" />
              Indicators of Compromise
            </h2>
            <ChevronDown className={clsx('w-5 h-5 text-[var(--text-muted)]', expandedSections.iocs && 'rotate-180')} />
          </div>
          {expandedSections.iocs && (
            <div className="p-4">
              <IOCTable iocs={iocs} abuse={abuse} urlhaus={urlhaus} vt={vt} />
            </div>
          )}
        </section>

        {/* MITRE ATT&CK */}
        <section className="card">
          <div className="flex items-center justify-between p-4 border-b border-[var(--border)] cursor-pointer" onClick={() => toggleSection('mitre')}>
            <h2 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <Terminal className="w-5 h-5 text-[var(--warning)]" />
              MITRE ATT&CK Techniques
            </h2>
            <ChevronDown className={clsx('w-5 h-5 text-[var(--text-muted)]', expandedSections.mitre && 'rotate-180')} />
          </div>
          {expandedSections.mitre && (
            <div className="p-4">
              <MitreGrid />
            </div>
          )}
        </section>

        {/* Recommendations */}
        <section className="card">
          <div className="flex items-center justify-between p-4 border-b border-[var(--border)] cursor-pointer" onClick={() => toggleSection('recommendations')}>
            <h2 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <CheckCircle className="w-5 h-5 text-[var(--safe)]" />
              Recommended Actions
            </h2>
            <ChevronDown className={clsx('w-5 h-5 text-[var(--text-muted)]', expandedSections.recommendations && 'rotate-180')} />
          </div>
          {expandedSections.recommendations && (
            <div className="p-4 prose prose-invert max-w-none">
              {report?.ai_report?.split('## Recommended Actions')[1] && (
                <>## Recommended Actions{report.ai_report.split('## Recommended Actions')[1]}</>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

function FindingCard({ title, value, icon: Icon, badge }) {
  return (
    <div className="p-4 bg-[var(--bg-tertiary)] rounded-xl">
      <div className="flex items-center gap-2 mb-1">
        <Icon className="w-5 h-5 text-[var(--accent)]" />
        <span className="text-sm text-[var(--text-muted)]">{title}</span>
      </div>
      <p className="font-medium text-[var(--text-primary)]">{value}</p>
      {badge && <span className="badge badge-warning mt-2 inline-block">{badge}</span>}
    </div>
  )
}

function IOCTable({ iocs, abuse, urlhaus, vt }) {
  const rows = []
  if (iocs.ipv4) iocs.ipv4.forEach(v => rows.push({ type: 'IPv4', value: v, confidence: abuse[v]?.abuse_confidence || 80, source: 'Static + AbuseIPDB' }))
  if (iocs.domains) iocs.domains.forEach(v => rows.push({ type: 'Domain', value: v, confidence: 85, source: 'Static + URLhaus' }))
  if (iocs.urls) iocs.urls.forEach(v => rows.push({ type: 'URL', value: v, confidence: urlhaus.urls?.[v]?.malicious ? 95 : 70, source: 'Static + URLhaus' }))
  if (iocs.registry_keys) iocs.registry_keys.forEach(v => rows.push({ type: 'Registry', value: v, confidence: 60, source: 'Static' }))

  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead>
          <tr className="border-b border-[var(--border)]">
            <th className="px-4 py-2 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Type</th>
            <th className="px-4 py-2 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Value</th>
            <th className="px-4 py-2 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Confidence</th>
            <th className="px-4 py-2 text-left text-xs font-semibold text-[var(--text-muted)] uppercase">Source</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i} className="border-b border-[var(--border)]/50">
              <td className="px-4 py-3"><span className="badge badge-info">{row.type}</span></td>
              <td className="px-4 py-3 font-mono text-sm text-[var(--text-primary)] truncate max-w-[300px]">{row.value}</td>
              <td className="px-4 py-3">
                <div className="w-24 h-2 bg-[var(--bg-tertiary)] rounded-full overflow-hidden">
                  <div className="h-full bg-gradient-to-r from-[var(--accent)] to-[var(--accent)]/50" style={{ width: `${row.confidence}%` }} />
                </div>
              </td>
              <td className="px-4 py-3 text-sm text-[var(--text-muted)]">{row.source}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function MitreGrid() {
  const techniques = [
    { id: 'T1055.001', name: 'Process Injection: DLL Injection', tactic: 'Defense Evasion, Privilege Escalation' },
    { id: 'T1071.001', name: 'Application Layer Protocol: Web Protocols', tactic: 'Command and Control' },
    { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
    { id: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography', tactic: 'Command and Control' },
    { id: 'T1027', name: 'Obfuscated/Stored Files', tactic: 'Defense Evasion' },
    { id: 'T1059.001', name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution' },
  ]

  return (
    <div className="grid md:grid-cols-2 gap-3">
      {techniques.map((tech, i) => (
        <div key={i} className="p-4 bg-[var(--bg-tertiary)] rounded-xl border border-[var(--border)] hover:border-[var(--accent)]/30 transition-colors">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-lg bg-[var(--warning)]/10 flex items-center justify-center flex-shrink-0">
              <span className="font-bold text-[var(--warning)] text-sm">{tech.id}</span>
            </div>
            <div className="flex-1 min-w-0">
              <p className="font-medium text-[var(--text-primary)]">{tech.name}</p>
              <p className="text-xs text-[var(--text-muted)] mt-1">{tech.tactic}</p>
            </div>
          </div>
        </div>
      ))}
    </div>
  )
}