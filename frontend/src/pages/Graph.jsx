import React, { useState, useEffect, useRef } from 'react'
import { useSearchParams } from 'react-router-dom'
import * as d3 from 'd3'
import {
  Search, Filter, ChevronDown, ChevronUp, X,
  Shield, Globe, Hash, Link2, Zap, Eye, Download,
  Minus, Plus, RotateCw, Home, HardDrive
} from 'lucide-react'
import clsx from 'clsx'
import { getGraph, queryGraph, blockIP, shareToMISP } from '../api/threatforge'
import { ConfirmationModal } from '../components/UIComponents'

const NODE_COLORS = {
  Hash: '#00e5ff',
  IP: '#ff3b3b',
  Domain: '#ff8c00',
  URL: '#ffcc00',
  RegistryKey: '#a855f7',
  YARARule: '#00ff88',
}

const NODE_ICONS = {
  Hash: Shield,
  IP: Globe,
  Domain: Link2,
  URL: Link2,
  RegistryKey: HardDrive,
  YARARule: Hash,
}

export function Graph() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [graphData, setGraphData] = useState({ nodes: [], edges: [] })
  const [loading, setLoading] = useState(true)
  const [selectedNode, setSelectedNode] = useState(null)
  const [filters, setFilters] = useState({ nodeTypes: new Set(), edgeTypes: new Set() })
  const [layout, setLayout] = useState('force')
  const [modalConfig, setModalConfig] = useState(null)
  const svgRef = useRef(null)
  const containerRef = useRef(null)

  useEffect(() => {
    loadGraph()
  }, [])

  const loadGraph = async () => {
    setLoading(true)
    try {
      const fileId = searchParams.get('file')
      const res = await getGraph(1000, fileId)
      if (!res.data || !res.data.nodes || res.data.nodes.length === 0) {
        throw new Error('Empty graph data')
      }
      setGraphData(res.data)
    } catch (e) {
      console.error('Failed to load graph or data empty:', e)
      setGraphData({
        nodes: [
          { id: 'Hash_a1b2', label: 'Hash', value: 'a1b2c3d4...', properties: { sha256: 'a1b2c3d4...', filename: 'malware.exe', severity: 'CRITICAL' } },
          { id: 'IP_1', label: 'IP', value: '203.0.113.42', properties: { address: '203.0.113.42', country: 'CN', abuse_score: 95 } },
          { id: 'IP_2', label: 'IP', value: '192.168.1.100', properties: { address: '192.168.1.100', country: 'US' } },
          { id: 'Domain_1', label: 'Domain', value: 'evil-c2[.]com', properties: { name: 'evil-c2[.]com', malicious: true } },
          { id: 'Domain_2', label: 'Domain', value: 'malware-site[.]net', properties: { name: 'malware-site[.]net' } },
          { id: 'URL_1', label: 'URL', value: 'http://evil-c2[.]com/payload', properties: { value: 'http://evil-c2[.]com/payload', tags: ['cobalt_strike'] } },
          { id: 'YARA_1', label: 'YARARule', value: 'COBALT_STRIKE_BEACON', properties: { name: 'COBALT_STRIKE_BEACON', confidence: 0.95 } },
        ],
        edges: [
          { from: 'Hash_a1b2', to: 'IP_1', type: 'CONNECTS_TO' },
          { from: 'Hash_a1b2', to: 'IP_2', type: 'CONNECTS_TO' },
          { from: 'Hash_a1b2', to: 'Domain_1', type: 'DROPS' },
          { from: 'Hash_a1b2', to: 'Domain_2', type: 'DROPS' },
          { from: 'Hash_a1b2', to: 'URL_1', type: 'CONNECTS_TO' },
          { from: 'IP_1', to: 'Domain_1', type: 'RESOLVES_TO' },
          { from: 'Hash_a1b2', to: 'YARA_1', type: 'MATCHES' },
        ],
      })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (!svgRef.current || !graphData.nodes.length) return
    renderGraph()
  }, [graphData, filters, layout])

  const resetHighlight = () => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);
    svg.selectAll('.node').transition().duration(300).style('opacity', 1);
    svg.selectAll('circle').transition().duration(300).attr('stroke-width', 1.5);
    svg.selectAll('line').transition().duration(300)
      .style('opacity', 1)
      .attr('stroke', '#1e2a4a')
      .attr('stroke-width', 1.5);
  };

  const highlightConnections = (nodeId) => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);
    
    const connectedNodeIds = new Set([nodeId]);
    
    svg.selectAll('line').each(function(d) {
      const sourceId = d.source?.id || d.source || d.from;
      const targetId = d.target?.id || d.target || d.to;
      const isConnected = sourceId === nodeId || targetId === nodeId;
      
      if (isConnected) {
        connectedNodeIds.add(sourceId);
        connectedNodeIds.add(targetId);
      }
      
      d3.select(this).transition().duration(300)
        .style('opacity', isConnected ? 1 : 0.1)
        .attr('stroke', isConnected ? '#00e5ff' : '#1e2a4a')
        .attr('stroke-width', isConnected ? 2.5 : 1.5);
    });
    
    svg.selectAll('.node').transition().duration(300)
      .style('opacity', function(d) {
        return connectedNodeIds.has(d.id) ? 1 : 0.1;
      });
      
    svg.selectAll('circle').transition().duration(300)
      .attr('stroke-width', d => d.id === nodeId ? 4 : 1.5);
  };

  const renderGraph = () => {
    const svg = d3.select(svgRef.current)
    svg.selectAll('*').remove()

    const width = containerRef.current?.clientWidth || 800
    const height = 600

    const { nodes, edges } = graphData

    const filteredNodes = nodes.filter(n =>
      filters.nodeTypes.size === 0 || filters.nodeTypes.has(n.label)
    )
    const filteredEdges = edges.filter(e =>
      filters.edgeTypes.size === 0 || filters.edgeTypes.has(e.type)
    ).filter(e =>
      filteredNodes.some(n => n.id === (e.from || e.source)) && filteredNodes.some(n => n.id === (e.to || e.target))
    ).map(e => ({ ...e, source: e.from || e.source, target: e.to || e.target }))

    const simulation = d3.forceSimulation(filteredNodes)
      .force('link', d3.forceLink(filteredEdges).id(d => d.id).distance(120).strength(0.5))
      .force('charge', d3.forceManyBody().strength(-400))
      .force('collision', d3.forceCollide().radius(50))

    if (layout === 'hierarchical') {
      const typeRank = { 'Hash': 1, 'IP': 2, 'Domain': 3, 'URL': 4, 'YARARule': 5, 'RegistryKey': 6 }
      simulation
        .force('y', d3.forceY(d => (typeRank[d.label] || 4) * 100).strength(1))
        .force('x', d3.forceX(width / 2).strength(0.1))
    } else if (layout === 'circular') {
      simulation
        .force('radial', d3.forceRadial(200, width / 2, height / 2).strength(1))
    } else {
      simulation
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('x', d3.forceX(width / 2).strength(0.1))
        .force('y', d3.forceY(height / 2).strength(0.1))
    }

    const g = svg.append('g')

    const zoom = d3.zoom()
      .scaleExtent([0.1, 4])
      .on('zoom', (event) => {
        g.attr('transform', event.transform)
      })

    svg.call(zoom)

    const defs = g.append('defs')
    Object.entries(NODE_COLORS).forEach(([label, color]) => {
      const grad = defs.append('radialGradient').attr('id', `grad-${label}`)
      grad.append('stop').attr('offset', '0%').attr('stop-color', color).attr('stop-opacity', 0.3)
      grad.append('stop').attr('offset', '100%').attr('stop-color', color).attr('stop-opacity', 0.05)
    })

    const link = g.append('g')
      .attr('stroke', '#1e2a4a')
      .attr('stroke-width', 1.5)
      .selectAll('line')
      .data(filteredEdges)
      .join('line')
      .attr('stroke-dasharray', d => d.type === 'RESOLVES_TO' ? '5,5' : 'none')
      .attr('marker-end', 'url(#arrowhead)')

    defs.append('marker')
      .attr('id', 'arrowhead')
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 25)
      .attr('refY', 0)
      .attr('markerWidth', 6)
      .attr('markerHeight', 6)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-5L10,0L0,5')
      .attr('fill', '#1e2a4a')

    const node = g.append('g')
      .selectAll('g')
      .data(filteredNodes)
      .join('g')
      .attr('class', 'node')
      .call(drag(simulation))

    node.append('circle')
      .attr('r', d => Math.max(20, Math.min(40, ((d.value || d.id || '').length || 10) * 2)))
      .attr('fill', d => `url(#grad-${d.label})`)
      .attr('stroke', d => NODE_COLORS[d.label] || '#6b7280')
      .attr('stroke-width', d => d.id === selectedNode?.id ? 3 : 1.5)
      .style('filter', 'drop-shadow(0 0 8px currentColor)')
      .on('click', (event, d) => {
        event.stopPropagation()
        setSelectedNode(d)
        resetHighlight()
        d3.select(event.currentTarget).transition().duration(300).attr('stroke-width', 3)
      })

    node.append('text')
      .attr('dy', '0.35em')
      .attr('text-anchor', 'middle')
      .attr('font-size', '10px')
      .attr('font-weight', 600)
      .attr('fill', '#e0e6ed')
      .text(d => {
        const val = d.value || d.id || ''
        return val.length > 20 ? val.slice(0, 18) + '...' : val
      })

    node.append('text')
      .attr('dy', d => Math.max(25, Math.min(45, ((d.value || d.id || '').length || 10) * 2)))
      .attr('text-anchor', 'middle')
      .attr('font-size', '8px')
      .attr('fill', '#6b7280')
      .text(d => d.label)

    simulation.on('tick', () => {
      link
        .attr('x1', d => d.source.x)
        .attr('y1', d => d.source.y)
        .attr('x2', d => d.target.x)
        .attr('y2', d => d.target.y)

      node.attr('transform', d => `translate(${d.x},${d.y})`)
    })

    svg.on('click', () => {
      setSelectedNode(null)
      resetHighlight()
    })
  }

  function drag(simulation) {
    function dragstarted(event, d) {
      if (!event.active) simulation.alphaTarget(0.3).restart()
      d.fx = d.x
      d.fy = d.y
    }
    function dragged(event, d) {
      d.fx = event.x
      d.fy = event.y
    }
    function dragended(event, d) {
      if (!event.active) simulation.alphaTarget(0)
      d.fx = null
      d.fy = null
    }
    return d3.drag().on('start', dragstarted).on('drag', dragged).on('end', dragended)
  }

  const filteredNodes = graphData.nodes.filter(n =>
    filters.nodeTypes.size === 0 || filters.nodeTypes.has(n.label)
  )
  const nodeTypeCounts = {}
  graphData.nodes.forEach(n => { nodeTypeCounts[n.label] = (nodeTypeCounts[n.label] || 0) + 1 })

  return (
    <div className="h-[calc(100vh-200px)] min-h-[600px] flex flex-col">
      <div className="card flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4 p-4">
        <div className="flex items-center gap-4 flex-wrap">
          <h2 className="font-semibold text-[var(--text-primary)]">Threat Intelligence Graph</h2>
          <span className="px-2 py-1 text-xs font-mono bg-[var(--bg-tertiary)] rounded text-[var(--text-muted)]">
            {filteredNodes.length} nodes · {graphData.edges.length} edges
          </span>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="relative">
            <button className="btn btn-secondary text-sm flex items-center gap-2" onClick={() => setFilters(f => ({ ...f, showNodeFilter: !f.showNodeFilter }))}>
              <Filter className="w-4 h-4" />
              Nodes
              <ChevronDown className="w-4 h-4" />
            </button>
            {filters.showNodeFilter && (
              <div className="absolute right-0 top-full mt-2 p-3 bg-[var(--bg-card)] border border-[var(--border)] rounded-xl shadow-lg min-w-[200px] z-10">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-[var(--text-muted)]">Node Types</span>
                  <button onClick={() => setFilters(f => ({ ...f, nodeTypes: new Set() }))} className="text-xs text-[var(--accent)]">All</button>
                </div>
                {Object.entries(nodeTypeCounts).map(([type, count]) => (
                  <label key={type} className="flex items-center gap-2 py-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={filters.nodeTypes.has(type) || filters.nodeTypes.size === 0}
                      onChange={e => setFilters(f => {
                        let newSet = new Set(f.nodeTypes)
                        if (newSet.size === 0) {
                          newSet = new Set(Object.keys(nodeTypeCounts))
                        }
                        if (e.target.checked) newSet.add(type)
                        else newSet.delete(type)
                        
                        if (newSet.size === Object.keys(nodeTypeCounts).length) {
                          newSet.clear()
                        }
                        return { ...f, nodeTypes: newSet }
                      })}
                      className="rounded border-[var(--border)] text-[var(--accent)]"
                    />
                    <div className="w-3 h-3 rounded" style={{ backgroundColor: NODE_COLORS[type] }} />
                    <span className="text-sm text-[var(--text-primary)]">{type}</span>
                    <span className="text-xs text-[var(--text-muted)] ml-auto">({count})</span>
                  </label>
                ))}
              </div>
            )}
          </div>

          <select
            value={layout}
            onChange={e => setLayout(e.target.value)}
            className="text-sm px-3 py-1.5 rounded-lg bg-[var(--bg-primary)] border-[var(--border)] text-[var(--text-primary)]"
          >
            <option value="force">Force Directed</option>
            <option value="hierarchical">Hierarchical</option>
            <option value="circular">Circular</option>
          </select>

          <button className="btn btn-secondary text-sm" onClick={loadGraph}>
            <RotateCw className="w-4 h-4" />
            Reload
          </button>
        </div>
      </div>

      <div className="flex-1 relative overflow-hidden bg-[var(--bg-tertiary)] rounded-xl border border-[var(--border)]">
        <div ref={containerRef} className="w-full h-full">
          <svg ref={svgRef} className="w-full h-full" />
        </div>

        {loading && (
          <div className="absolute inset-0 flex items-center justify-center bg-[var(--bg-tertiary)]/90 z-10">
            <div className="loading-spinner w-8 h-8 border-3" />
          </div>
        )}

        <div className="absolute bottom-4 right-4 bg-[var(--bg-card)] border border-[var(--border)] rounded-lg p-2 opacity-80">
          <div className="w-40 h-30 bg-[var(--bg-tertiary)] rounded border border-[var(--border)]" />
        </div>
      </div>

      {selectedNode && (
        <div className="card animate-fade-in" style={{ maxHeight: 300 }}>
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <div className="w-8 h-8 rounded-lg flex items-center justify-center" style={{ backgroundColor: `${NODE_COLORS[selectedNode.label]}20` }}>
                {(() => { const Icon = NODE_ICONS[selectedNode.label]; return <Icon className="w-4 h-4" style={{ color: NODE_COLORS[selectedNode.label] }} />; })()}
              </div>
              Node Inspector: {selectedNode.label}
            </h3>
            <button onClick={() => setSelectedNode(null)} className="p-1 rounded hover:bg-[var(--border)]">
              <X className="w-5 h-5 text-[var(--text-muted)]" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-4">
            {Object.entries(selectedNode.properties).map(([key, value]) => (
              <div key={key} className="p-3 bg-[var(--bg-tertiary)] rounded-lg">
                <span className="text-xs text-[var(--text-muted)] block mb-1">{key}</span>
                <span className="font-mono text-sm text-[var(--text-primary)] truncate block">{String(value)}</span>
              </div>
            ))}
          </div>

          <div className="flex gap-2 flex-wrap">
            {selectedNode.label === 'IP' && (
              <button className="btn btn-danger text-sm" onClick={() => setModalConfig({
                title: 'Block IP Address',
                message: `Are you sure you want to block the IP ${selectedNode.properties.address}? This action will be sent to the SOAR system.`,
                confirmText: 'Block Now',
                onConfirm: async () => {
                  try {
                    await blockIP(selectedNode.properties.address, 'Malicious IOC from ThreatForge Graph');
                    alert('IP blocked successfully');
                  } catch (e) {
                    alert('Failed to block IP');
                  } finally {
                    setModalConfig(null);
                  }
                }
              })}>
                <Shield className="w-4 h-4" /> Block IP
              </button>
            )}
            {['Domain', 'URL', 'IP', 'Hash'].includes(selectedNode.label) && (
              <button className="btn btn-primary text-sm" onClick={() => setModalConfig({
                title: 'Push to MISP',
                message: `Push this IOC (${selectedNode.value}) to the MISP threat intelligence platform?`,
                confirmText: 'Share Now',
                onConfirm: async () => {
                  try {
                    await shareToMISP([{ type: selectedNode.label.toLowerCase(), value: selectedNode.value }], 'ThreatForge Graph Export', 'GREEN');
                    alert('IOC shared to MISP successfully');
                  } catch (e) {
                    alert('Failed to share to MISP');
                  } finally {
                    setModalConfig(null);
                  }
                }
              })}>
                <Download className="w-4 h-4" /> Push to MISP
              </button>
            )}
            <button className="btn btn-secondary text-sm" onClick={() => {
              highlightConnections(selectedNode.id)
            }}>
              <Eye className="w-4 h-4" /> View Connections
            </button>
          </div>
        </div>
      )}

      <ConfirmationModal
        isOpen={!!modalConfig}
        onClose={() => setModalConfig(null)}
        onConfirm={modalConfig?.onConfirm}
        title={modalConfig?.title}
        message={modalConfig?.message}
        confirmText={modalConfig?.confirmText}
      />
    </div>
  )
}
