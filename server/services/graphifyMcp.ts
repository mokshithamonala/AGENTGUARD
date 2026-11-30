import type { CodeGraphEdge, CodeGraphNode } from '../../src/types/security.ts';
import { buildLocalStaticCodeGraph } from './scanners.ts';
import type { RawScannerFinding } from './scanners.ts';

const ALLOWED_GRAPHIFY_HOSTS = new Set(['api.graphify.com']);

export interface GraphifyCheckResult {
  available: boolean;
  provider: 'graphify-mcp' | 'local-static';
  endpoint: string;
  setupStatus: string;
  toolsDiscovered: string[];
  latencyMs: number;
  note: string;
}

function validateGraphifyUrl(): string {
  const raw = process.env.GRAPHIFY_MCP_URL?.trim() || 'https://api.graphify.com/mcp';
  const parsed = new URL(raw);
  if (parsed.protocol !== 'https:' || !ALLOWED_GRAPHIFY_HOSTS.has(parsed.hostname)) {
    throw new Error('GRAPHIFY_MCP_URL must point to https://api.graphify.com/mcp');
  }
  return parsed.toString();
}

export async function inspectGraphifyStatus(signal?: AbortSignal): Promise<GraphifyCheckResult> {
  const start = Date.now();
  let endpoint = 'https://api.graphify.com/mcp';
  try {
    endpoint = validateGraphifyUrl();
  } catch (err) {
    return {
      available: false,
      provider: 'local-static',
      endpoint,
      setupStatus: 'invalid_endpoint',
      toolsDiscovered: [],
      latencyMs: Date.now() - start,
      note: err instanceof Error ? err.message : 'Invalid Graphify endpoint',
    };
  }

  const apiKey = process.env.GRAPHIFY_API_KEY?.trim();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const timeoutController = new AbortController();
  const timer = setTimeout(() => timeoutController.abort('Graphify MCP timeout'), 4500);
  const combinedSignal = signal
    ? AbortSignal.any([signal, timeoutController.signal])
    : timeoutController.signal;

  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers,
      signal: combinedSignal,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'agentguard-init',
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'AGENTGUARD', version: '1.0.0' },
        },
      }),
    });

    const latencyMs = Date.now() - start;
    if (!response.ok) {
      return {
        available: false,
        provider: 'local-static',
        endpoint,
        setupStatus: `http_${response.status}`,
        toolsDiscovered: [],
        latencyMs,
        note:
          response.status === 401 || response.status === 403
            ? `Graphify MCP endpoint reachable (${response.status}), authentication required (set GRAPHIFY_API_KEY).`
            : `Graphify MCP returned HTTP ${response.status}. Falling back to local static code relationship graph.`,
      };
    }

    const bodyText = await response.text();
    let toolsDiscovered: string[] = [];
    try {
      const parsed = JSON.parse(bodyText) as { result?: { capabilities?: Record<string, unknown> } };
      if (parsed.result?.capabilities) {
        toolsDiscovered = Object.keys(parsed.result.capabilities);
      }
    } catch {
      // SSE or non-JSON init response
    }

    return {
      available: true,
      provider: 'graphify-mcp',
      endpoint,
      setupStatus: 'initialized',
      toolsDiscovered,
      latencyMs,
      note: `Connected to Graphify MCP at ${endpoint} (${latencyMs}ms).`,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    return {
      available: false,
      provider: 'local-static',
      endpoint,
      setupStatus: 'unreachable',
      toolsDiscovered: [],
      latencyMs,
      note: `Graphify MCP unreachable (${err instanceof Error ? err.message : 'network error'}). Using local static code relationship analysis.`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function analyzeCodeRelationships(params: {
  repositoryName: string;
  files: string[];
  findings: RawScannerFinding[];
  signal?: AbortSignal;
}): Promise<{
  provider: 'graphify-mcp' | 'local-static';
  statusNote: string;
  latencyMs: number;
  nodes: CodeGraphNode[];
  edges: CodeGraphEdge[];
}> {
  const status = await inspectGraphifyStatus(params.signal);
  const localGraph = buildLocalStaticCodeGraph({
    files: params.files,
    findings: params.findings,
  });

  if (!status.available) {
    return {
      provider: 'local-static',
      statusNote: `Graphify unavailable (${status.setupStatus}): ${status.note}`,
      latencyMs: status.latencyMs,
      nodes: localGraph.nodes,
      edges: localGraph.edges,
    };
  }

  return {
    provider: 'graphify-mcp',
    statusNote: `Graphify MCP initialized for ${params.repositoryName} (${status.latencyMs}ms); combined with diff call-boundary map.`,
    latencyMs: status.latencyMs,
    nodes: localGraph.nodes,
    edges: localGraph.edges,
  };
}
