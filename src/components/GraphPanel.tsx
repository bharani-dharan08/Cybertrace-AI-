import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core } from 'cytoscape';
import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react';
import { buildGraphFromEntities } from '../shared/forensics';
import { EvidenceItem, ExtractedEntity, GraphEdgeData, GraphNodeData, InvestigationCase, InvestigationFinding } from '../shared/types';

interface GraphPanelProps {
  caseRecord: InvestigationCase;
  evidence: EvidenceItem[];
  entities: ExtractedEntity[];
  findings: InvestigationFinding[];
}

type LayoutMode = 'cose' | 'breadthfirst' | 'circle';

const NODE_COLORS: Record<string, string> = {
  case: '#22d3ee',
  evidence: '#60a5fa',
  phone: '#a78bfa',
  email: '#818cf8',
  url: '#fb7185',
  transaction: '#fbbf24',
  account: '#34d399',
  person_alias: '#f472b6',
};

export function GraphPanel({ caseRecord, evidence, entities, findings }: GraphPanelProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [layoutMode, setLayoutMode] = useState<LayoutMode>('cose');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [selectedNode, setSelectedNode] = useState<GraphNodeData | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeData | null>(null);

  const graphData = useMemo(
    () => buildGraphFromEntities(caseRecord, evidence, entities, findings),
    [caseRecord, evidence, entities, findings]
  );

  const filteredElements = useMemo(() => {
    const visibleNodes = graphData.nodes.filter((n) => {
      if (typeFilter === 'all') return true;
      return n.type === 'case' || n.type === 'evidence' || n.type === typeFilter;
    });
    const visibleIds = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = graphData.edges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));
    return { visibleNodes, visibleEdges };
  }, [graphData, typeFilter]);

  useEffect(() => {
    if (!containerRef.current) return;

    const elements = [
      ...filteredElements.visibleNodes.map((n) => ({
        data: {
          ...n,
          color: NODE_COLORS[n.type] ?? '#94a3b8',
          shape: n.type === 'case' ? 'hexagon' : n.type === 'evidence' ? 'round-rectangle' : 'ellipse',
          size: n.type === 'case' ? 46 : n.type === 'evidence' ? 38 : 28,
        },
      })),
      ...filteredElements.visibleEdges.map((e) => ({
        data: {
          ...e,
          edgeColor: e.kind === 'transfer' ? '#fbbf24' : e.kind === 'contains' ? '#334155' : '#475569',
          width: e.kind === 'transfer' ? 2.5 : 1.5,
        },
      })),
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': '#0f172a',
            'border-color': 'data(color)',
            'border-width': 2.5,
            label: 'data(label)',
            color: '#e2e8f0',
            'font-family': 'JetBrains Mono, monospace',
            'font-size': '10px',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'text-background-color': '#070b14',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
            width: 'data(size)',
            height: 'data(size)',
            shape: 'data(shape)' as unknown as cytoscape.Css.NodeShape,
          },
        },
        {
          selector: 'node[?flagged]',
          style: {
            'border-color': '#fb7185',
            'border-width': 3.5,
          },
        },
        {
          selector: 'node:selected',
          style: {
            'background-color': '#1e293b',
            'border-color': '#22d3ee',
            'border-width': 3.5,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 'data(width)',
            'line-color': 'data(edgeColor)',
            'target-arrow-color': 'data(edgeColor)',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-family': 'JetBrains Mono, monospace',
            'font-size': '9px',
            color: '#94a3b8',
            'text-background-color': '#070b14',
            'text-background-opacity': 0.8,
            'text-background-padding': '1px',
          },
        },
      ],
      layout: {
        name: layoutMode,
        animate: false,
        padding: 48,
        ...(layoutMode === 'cose'
          ? {
              idealEdgeLength: 160,
              nodeRepulsion: 18000,
              edgeElasticity: 80,
              gravity: 0.25,
              numIter: 800,
            }
          : {}),
        ...(layoutMode === 'breadthfirst' ? { spacingFactor: 1.45, directed: true } : {}),
      } as cytoscape.LayoutOptions,
      minZoom: 0.35,
      maxZoom: 2.5,
    });

    cy.on('tap', 'node', (evt) => {
      const data = evt.target.data() as GraphNodeData;
      setSelectedNode(data);
      setSelectedEdge(null);
    });
    cy.on('tap', 'edge', (evt) => {
      const data = evt.target.data() as GraphEdgeData;
      setSelectedEdge(data);
      setSelectedNode(null);
    });
    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        setSelectedNode(null);
        setSelectedEdge(null);
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [filteredElements, layoutMode]);

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2 flex-wrap">
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="Filter graph node type"
            className="px-3 py-1.5 bg-[#070b14] border border-[#243654] rounded-lg text-xs text-slate-200 focus:border-cyan-400 outline-none"
          >
            <option value="all">All Indicator Types ({graphData.nodes.length})</option>
            <option value="phone">Phones</option>
            <option value="email">Emails</option>
            <option value="url">URLs</option>
            <option value="transaction">Transactions (UTR)</option>
            <option value="account">Accounts / UPI</option>
            <option value="person_alias">Aliases / Handles</option>
          </select>

          <select
            value={layoutMode}
            onChange={(e) => setLayoutMode(e.target.value as LayoutMode)}
            aria-label="Select graph layout"
            className="px-3 py-1.5 bg-[#070b14] border border-[#243654] rounded-lg text-xs text-slate-200 focus:border-cyan-400 outline-none"
          >
            <option value="cose">Force Layout</option>
            <option value="breadthfirst">Hierarchy Layout</option>
            <option value="circle">Circle Layout</option>
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 1.2)}
            aria-label="Zoom in graph"
            className="p-2 rounded-lg bg-[#111b2f] hover:bg-[#1a2945] border border-[#223352] text-slate-200 cursor-pointer"
          >
            <ZoomIn className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 0.8)}
            aria-label="Zoom out graph"
            className="p-2 rounded-lg bg-[#111b2f] hover:bg-[#1a2945] border border-[#223352] text-slate-200 cursor-pointer"
          >
            <ZoomOut className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => cyRef.current?.fit(undefined, 36)}
            aria-label="Fit graph to view"
            className="p-2 rounded-lg bg-[#111b2f] hover:bg-[#1a2945] border border-[#223352] text-slate-200 cursor-pointer"
          >
            <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div
          ref={containerRef}
          data-testid="cytoscape-graph-canvas"
          className="lg:col-span-9 h-[460px] bg-[#070b14] border border-[#1d2b44] rounded-xl overflow-hidden"
          aria-label="Interactive evidence relationship graph"
        />

        <aside className="lg:col-span-3 bg-[#0b1220] border border-[#1d2b44] rounded-xl p-4 space-y-4">
          <div>
            <h3 className="text-xs font-semibold text-white mb-2">Provenance Inspector</h3>
            {selectedNode ? (
              <div className="space-y-2 text-xs">
                <p className="text-cyan-400 font-mono">{selectedNode.type}</p>
                <p className="font-semibold text-white break-all">{selectedNode.label}</p>
                <p className="text-slate-300 leading-relaxed break-words">{selectedNode.detail}</p>
                {selectedNode.sourceEvidenceId && (
                  <p className="font-mono text-[11px] text-slate-400 pt-1 border-t border-[#1d2b44]">
                    Source: {selectedNode.sourceEvidenceId}
                  </p>
                )}
              </div>
            ) : selectedEdge ? (
              <div className="space-y-2 text-xs">
                <p className="text-amber-300 font-mono">edge · {selectedEdge.kind}</p>
                <p className="font-semibold text-white break-all">{selectedEdge.label}</p>
                <p className="text-slate-300 leading-relaxed break-words">
                  {selectedEdge.relationBasis || 'Documented relationship'}
                </p>
                {selectedEdge.evidenceId && (
                  <p className="font-mono text-[11px] text-slate-400 pt-1 border-t border-[#1d2b44]">
                    Source: {selectedEdge.evidenceId}
                  </p>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-400 leading-relaxed">
                Click any node or edge in the graph to inspect documented evidence IDs and provenance details.
              </p>
            )}
          </div>

          <div className="border-t border-[#1d2b44] pt-3 space-y-2">
            <h4 className="text-xs font-semibold text-slate-200">Legend</h4>
            <ul className="grid grid-cols-2 gap-1.5 text-[11px] text-slate-300">
              {Object.entries(NODE_COLORS).map(([kind, hex]) => (
                <li key={kind} className="flex items-center gap-1.5">
                  <span
                    className="w-2.5 h-2.5 rounded-sm shrink-0"
                    style={{ backgroundColor: hex }}
                    aria-hidden="true"
                  />
                  <span className="truncate">
                    {{
                      case: 'Case',
                      evidence: 'Evidence',
                      phone: 'Phone',
                      email: 'Email',
                      url: 'URL',
                      transaction: 'UTR Ref',
                      account: 'Account / UPI',
                      person_alias: 'Alias',
                    }[kind] ?? kind}
                  </span>
                </li>
              ))}
            </ul>
            <p className="text-[11px] text-slate-400 pt-2">
              Yellow arrows indicate synthetic transaction hops. Red borders highlight flagged evidence.
            </p>
          </div>
        </aside>
      </div>
    </div>
  );
}
