import { useState } from 'react';
import type { CodeGraphEdge, CodeGraphNode } from '../types/security';

interface CodeGraphCanvasProps {
  nodes: CodeGraphNode[];
  edges: CodeGraphEdge[];
  statusNote: string;
}

export function CodeGraphCanvas({ nodes, edges, statusNote }: CodeGraphCanvasProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(nodes[0]?.id ?? null);

  if (nodes.length === 0) {
    return (
      <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-8 text-center">
        <p className="text-sm text-slate-400">
          No code relationship graph nodes were generated for this pull request.
        </p>
      </div>
    );
  }

  const colX = [40, 320, 600];
  const rowY = [40, 145, 250];

  const getCoords = (node: CodeGraphNode) => {
    const x = colX[Math.min(node.column, colX.length - 1)] ?? 40;
    const y = rowY[Math.min(node.row, rowY.length - 1)] ?? 40;
    return { x, y, width: 224, height: 74 };
  };

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const selected = nodes.find((n) => n.id === selectedNodeId) ?? nodes[0];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/90 pb-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Code Relationship &amp; Taint Flow Map
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">{statusNote}</p>
        </div>
        <div className="flex items-center gap-4 text-xs text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-rose-400 inline-block" />
            Verified tainted edge
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-slate-500 inline-block" />
            Clean call edge
          </span>
        </div>
      </div>

      <div className="border border-slate-800 bg-[#0B111E] rounded-lg overflow-x-auto">
        <svg
          viewBox="0 0 870 355"
          className="w-full min-w-[700px] h-[340px]"
          role="img"
          aria-label="Pull request code relationship and taint flow diagram"
        >
          <defs>
            <marker
              id="arrow-tainted"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
            >
              <path d="M0,1 L7,4 L0,7 Z" fill="#F87171" />
            </marker>
            <marker
              id="arrow-clean"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
            >
              <path d="M0,1 L7,4 L0,7 Z" fill="#64748B" />
            </marker>
          </defs>

          {edges.map((edge) => {
            const fromNode = nodeMap.get(edge.from);
            const toNode = nodeMap.get(edge.to);
            if (!fromNode || !toNode) return null;
            const a = getCoords(fromNode);
            const b = getCoords(toNode);
            const x1 = a.x + a.width;
            const y1 = a.y + a.height / 2;
            const x2 = b.x - 4;
            const y2 = b.y + b.height / 2;
            const midX = (x1 + x2) / 2;
            const midY = (y1 + y2) / 2 - 8;

            return (
              <g key={edge.id}>
                <path
                  d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={edge.tainted ? '#F87171' : '#475569'}
                  strokeWidth={edge.tainted ? 2 : 1.5}
                  strokeDasharray={edge.tainted ? undefined : '4 3'}
                  markerEnd={edge.tainted ? 'url(#arrow-tainted)' : 'url(#arrow-clean)'}
                />
                <text
                  x={midX}
                  y={midY}
                  textAnchor="middle"
                  className="fill-slate-400 text-[10px] font-mono"
                >
                  {edge.label}
                </text>
              </g>
            );
          })}

          {nodes.map((node) => {
            const box = getCoords(node);
            const isSelected = selected?.id === node.id;
            const borderStroke = isSelected
              ? '#22D3EE'
              : node.tainted
                ? '#F87171'
                : '#334155';

            return (
              <g
                key={node.id}
                onClick={() => setSelectedNodeId(node.id)}
                className="cursor-pointer"
              >
                <rect
                  x={box.x}
                  y={box.y}
                  width={box.width}
                  height={box.height}
                  rx={6}
                  fill="#111A2B"
                  stroke={borderStroke}
                  strokeWidth={isSelected ? 2 : 1}
                />
                <text
                  x={box.x + 12}
                  y={box.y + 20}
                  className={`text-[10px] font-mono ${
                    node.tainted ? 'fill-rose-400' : 'fill-cyan-400'
                  }`}
                >
                  {node.kind} · L{node.line}
                </text>
                <text
                  x={box.x + 12}
                  y={box.y + 40}
                  className="fill-slate-100 text-[12px] font-semibold"
                >
                  {node.label.length > 26 ? `${node.label.slice(0, 26)}…` : node.label}
                </text>
                <text
                  x={box.x + 12}
                  y={box.y + 58}
                  className="fill-slate-400 text-[10px] font-mono"
                >
                  {node.symbol.length > 28 ? `${node.symbol.slice(0, 28)}…` : node.symbol}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selected && (
        <div className="flex flex-wrap items-center justify-between gap-4 border border-slate-800 bg-[#0F1623] rounded-lg px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-slate-300">
            <span className="font-semibold text-slate-100">{selected.label}</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono text-cyan-300">{selected.symbol}</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono text-slate-400">
              {selected.filePath}:{selected.line}
            </span>
          </div>
          <span
            className={`font-medium ${
              selected.tainted ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {selected.tainted ? 'Tainted execution path' : 'Verified clean boundary'}
          </span>
        </div>
      )}
    </div>
  );
}
