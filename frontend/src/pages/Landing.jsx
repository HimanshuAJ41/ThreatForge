import React from 'react'
import {
  Shield, Zap, Network, FileText, Clock, TrendingUp,
  AlertTriangle, CheckCircle, ArrowRight, BarChart2,
  Upload as UploadIcon, Search, Filter, ChevronDown
} from 'lucide-react'
import clsx from 'clsx'

export function Landing() {
  const stats = [
    { value: '<5 min', label: 'Avg Analysis Time', icon: Clock },
    { value: '80%', label: 'Workload Reduction', icon: TrendingUp },
    { value: '100%', label: 'Open Source', icon: Shield },
    { value: '6000+', label: 'Orgs Protected', icon: Network },
  ]

  const pipelineStages = [
    { name: 'Upload', desc: 'File intake & validation', icon: UploadIcon, status: 'completed' },
    { name: 'Parse', desc: 'PE headers & sections', icon: FileText, status: 'completed' },
    { name: 'Extract', desc: 'Strings, IPs, URLs', icon: Search, status: 'completed' },
    { name: 'YARA', desc: 'Rule matching', icon: Filter, status: 'active' },
    { name: 'Enrich', desc: 'VT, AbuseIPDB, URLhaus', icon: Network, status: 'pending' },
    { name: 'Score', desc: 'Threat calculation', icon: BarChart2, status: 'pending' },
    { name: 'AI Report', desc: 'Claude-generated', icon: FileText, status: 'pending' },
    { name: 'Graph', desc: 'Neo4j IOC mapping', icon: Network, status: 'pending' },
    { name: 'SOAR', desc: 'Auto-response', icon: Zap, status: 'pending' },
  ]

  const features = [
    {
      icon: FileText,
      title: 'Static Analysis',
      desc: 'PE parsing, entropy calculation, import analysis, string extraction',
      badge: 'Phase 1'
    },
    {
      icon: Search,
      title: 'YARA Scanning',
      desc: '4000+ rules from YARA-Rules repo + Malpedia families',
      badge: 'Phase 1'
    },
    {
      icon: Network,
      title: 'Threat Enrichment',
      desc: 'VirusTotal, AbuseIPDB, URLhaus parallel lookups',
      badge: 'Phase 2'
    },
    {
      icon: Brain,
      title: 'AI Reports',
      desc: 'Claude 3.5 Sonnet generates professional threat reports',
      badge: 'Phase 3'
    },
    {
      icon: Network,
      title: 'Graph Intelligence',
      desc: 'Neo4j IOC relationships with interactive visualization',
      badge: 'Phase 3'
    },
    {
      icon: Zap,
      title: 'SOAR Integration',
      desc: 'TheHive cases, firewall blocks, EDR isolation',
      badge: 'Phase 5'
    },
  ]

  return (
    <div className="min-h-screen">
      {/* Hero Section */}
      <section className="relative min-h-[90vh] flex items-center justify-center overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-br from-[var(--accent)]/5 via-transparent to-[var(--critical)]/5" />
        <div className="absolute inset-0" style={{ backgroundImage: "url(\"data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='%2300e5ff' fill-opacity='0.03'%3E%3Cpath d='M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z'/%3E%3C/g%3E%3C/svg%3E\")" }} />

        <div className="relative max-w-7xl mx-auto px-6 py-20 lg:py-32">
          <div className="text-center max-w-4xl mx-auto animate-fade-in">
            <div className="inline-flex items-center gap-2 px-4 py-2 rounded-full bg-[var(--accent)]/10 border border-[var(--accent)]/20 text-[var(--accent)] text-sm font-medium mb-8">
              <span className="w-2 h-2 rounded-full bg-[var(--accent)] animate-pulse" />
              ThreatForge v1.0 — Production Ready
            </div>

            <h1 className="text-5xl lg:text-7xl font-bold leading-tight mb-6 bg-gradient-to-r from-[var(--text-primary)] via-[var(--accent)] to-[var(--critical)] bg-clip-text text-transparent">
              Detect. Analyze. Respond.
              <br />
              <span className="text-4xl lg:text-5xl font-normal">Automatically.</span>
            </h1>

            <p className="text-lg lg:text-xl text-[var(--text-muted)] max-w-2xl mx-auto mb-10 leading-relaxed">
              AI-powered malware analysis platform that transforms hours of manual
              reverse engineering into minutes of automated intelligence.
              From binary upload to threat graph in under 5 minutes.
            </p>

            <div className="flex flex-col sm:flex-row items-center justify-center gap-4 mb-16">
              <a href="/upload" className="btn btn-primary text-lg px-8 py-3">
                <UploadIcon className="w-5 h-5" />
                Launch Platform
              </a>
              <a href="#features" className="btn btn-secondary text-lg px-8 py-3">
                Explore Features
                <ArrowRight className="w-5 h-5" />
              </a>
            </div>

            {/* Floating stat cards */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 max-w-3xl mx-auto">
              {stats.map((stat, i) => (
                <div
                  key={stat.label}
                  className="card glass group animate-fade-in"
                  style={{ animationDelay: `${i * 100}ms` }}
                >
                  <stat.icon className="w-6 h-6 text-[var(--accent)] mx-auto mb-2 group-hover:scale-110 transition-transform" />
                  <p className="text-2xl lg:text-3xl font-bold text-[var(--text-primary)]">{stat.value}</p>
                  <p className="text-sm text-[var(--text-muted)]">{stat.label}</p>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Scroll indicator */}
        <div className="absolute bottom-8 left-1/2 -translate-x-1/2 animate-bounce">
          <svg className="w-6 h-6 text-[var(--text-muted)]" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 14l-7 7m0 0l-7-7m7 7V3" />
          </svg>
        </div>
      </section>

      {/* Pipeline Strip */}
      <section id="pipeline" className="py-20 bg-[var(--bg-sidebar)]/50 border-y border-[var(--border)]">
        <div className="max-w-7xl mx-auto px-6">
          <div className="text-center mb-12">
            <h2 className="text-3xl font-bold text-[var(--text-primary)] mb-4">9-Stage Analysis Pipeline</h2>
            <p className="text-[var(--text-muted)] max-w-2xl mx-auto">Every sample flows through our automated pipeline — no manual intervention required</p>
          </div>

          <div className="flex flex-col lg:flex-row items-center gap-4 overflow-x-auto pb-4 -mx-6 px-6">
            {pipelineStages.map((stage, i) => (
              <div
                key={stage.name}
                className={clsx('pipeline-stage flex-shrink-0 min-w-[280px] lg:min-w-0 lg:flex-1', stage.status)}
              >
                <div className={clsx('stage-icon',
                  stage.status === 'completed' && 'bg-[var(--safe)]/20 text-[var(--safe)]',
                  stage.status === 'active' && 'bg-[var(--accent)]/20 text-[var(--accent)] animate-pulse',
                  stage.status === 'pending' && 'bg-[var(--border)] text-[var(--text-muted)]'
                )}>
                  <stage.icon className="w-6 h-6" />
                </div>
                <div className="stage-info">
                  <div className="stage-name">{stage.name}</div>
                  <div className="stage-desc">{stage.desc}</div>
                </div>
                {i < pipelineStages.length - 1 && (
                  <div className={clsx('w-8 lg:w-12 flex items-center justify-center',
                    stage.status === 'completed' && 'text-[var(--safe)]',
                    stage.status === 'active' && 'text-[var(--accent)]'
                  )}>
                    <ArrowRight className="w-5 h-5" />
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Features Grid */}
      <section id="features" className="py-20">
        <div className="max-w-7xl mx-auto px-6">
          <div className="text-center mb-16">
            <h2 className="text-3xl font-bold text-[var(--text-primary)] mb-4">Built for Security Teams</h2>
            <p className="text-[var(--text-muted)] max-w-2xl mx-auto">Comprehensive analysis capabilities designed for modern threat hunting and incident response</p>
          </div>

          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
            {features.map((feature, i) => (
              <div
                key={feature.title}
                className="card group animate-fade-in hover:glow-accent transition-all duration-300"
                style={{ animationDelay: `${i * 100}ms` }}
              >
                <div className="flex items-center justify-between mb-4">
                  <div className="w-12 h-12 rounded-xl bg-[var(--accent)]/10 flex items-center justify-center group-hover:bg-[var(--accent)]/20 transition-colors">
                    <feature.icon className="w-6 h-6 text-[var(--accent)]" />
                  </div>
                  <span className="badge badge-info">{feature.badge}</span>
                </div>
                <h3 className="text-lg font-semibold text-[var(--text-primary)] mb-2">{feature.title}</h3>
                <p className="text-[var(--text-muted)] text-sm">{feature.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Tech Stack */}
      <section className="py-20 bg-[var(--bg-sidebar)]/50 border-y border-[var(--border)]">
        <div className="max-w-7xl mx-auto px-6">
          <div className="text-center mb-12">
            <h2 className="text-3xl font-bold text-[var(--text-primary)] mb-4">Production-Ready Stack</h2>
            <p className="text-[var(--text-muted)] max-w-2xl mx-auto">Modern technologies chosen for scalability, performance, and developer experience</p>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-6">
            {[
              { name: 'React 18', color: '#61dafb' },
              { name: 'Tailwind CSS', color: '#38bdf8' },
              { name: 'Python 3.11', color: '#3776ab' },
              { name: 'Flask', color: '#000' },
              { name: 'Neo4j', color: '#008cc1' },
              { name: 'Redis', color: '#dc382d' },
              { name: 'Celery', color: '#37814a' },
              { name: 'Docker', color: '#2496ed' },
            ].map((tech, i) => (
              <div
                key={tech.name}
                className="card text-center group animate-fade-in"
                style={{ animationDelay: `${i * 50}ms` }}
              >
                <div className="w-16 h-16 mx-auto mb-4 rounded-xl flex items-center justify-center"
                  style={{ background: `${tech.color}15` }}>
                  <span className="font-bold text-xl" style={{ color: tech.color }}>{tech.name.split(' ')[0]}</span>
                </div>
                <p className="font-medium text-[var(--text-primary)]">{tech.name}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="py-12 bg-[var(--bg-sidebar)] border-t border-[var(--border)]">
        <div className="max-w-7xl mx-auto px-6 text-center">
          <div className="flex items-center justify-center gap-2 mb-4">
            <Shield className="w-6 h-6 text-[var(--accent)]" />
            <span className="font-bold text-xl text-[var(--text-primary)]">ThreatForge</span>
          </div>
          <p className="text-[var(--text-muted)] mb-4">
            AI-powered malware analysis & threat intelligence platform
          </p>
          <div className="flex items-center justify-center gap-6 text-sm text-[var(--text-muted)]">
            <a href="#" className="hover:text-[var(--accent)]">Documentation</a>
            <a href="#" className="hover:text-[var(--accent)]">API Reference</a>
            <a href="#" className="hover:text-[var(--accent)]">Community</a>
            <a href="#" className="hover:text-[var(--accent)]">GitHub</a>
          </div>
          <p className="mt-6 text-xs text-[var(--text-muted)]">
            © 2024 ThreatForge. Built for security teams. Open source at heart.
          </p>
        </div>
      </footer>
    </div>
  )
}

// Brain icon (not in lucide, using a simple one)
function Brain({ className, ...props }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" {...props}>
      <path d="M12 5a3 3 0 1 0-3 3c0 1.5.5 2.5 1 3-1.5 1-2 2.5-2 4a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2c0-1.5-.5-3-2-4 1.5-.5 1-1.5 1-3a3 3 0 1 0-3-3z" />
      <path d="M9 13h.01M15 13h.01" />
    </svg>
  )
}