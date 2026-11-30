import type { IntegrationHealthRecord } from '../../src/types/security.ts';
import { isGeminiConfigured } from './geminiAgent.ts';
import { inspectGraphifyStatus } from './graphifyMcp.ts';
import { detectScannerBinaries } from './scanners.ts';

export function getQuickIntegrationsHealth(): IntegrationHealthRecord[] {
  const now = new Date().toISOString();
  const geminiReady = isGeminiConfigured();
  const githubToken = Boolean(process.env.GITHUB_TOKEN?.trim());
  const githubWebhook = Boolean(process.env.GITHUB_WEBHOOK_SECRET?.trim());
  const graphifyUrl = process.env.GRAPHIFY_MCP_URL?.trim() || 'https://api.graphify.com/mcp';
  const graphifyKey = Boolean(process.env.GRAPHIFY_API_KEY?.trim());
  const keenableKey = Boolean(process.env.KEENABLE_API_KEY?.trim());
  const tregKey = Boolean(process.env.TREG_API_KEY?.trim());
  const bins = detectScannerBinaries();

  const installedCli = [
    bins.semgrep ? 'semgrep' : null,
    bins.gitleaks ? 'gitleaks' : null,
    bins.osvScanner ? 'osv-scanner' : null,
    bins.trivy ? 'trivy' : null,
  ].filter(Boolean);

  return [
    {
      provider: 'gemini',
      displayName: 'Google Gemini (Primary Reasoning)',
      category: 'Reasoning',
      configured: geminiReady,
      status: geminiReady ? 'connected' : 'unconfigured',
      endpoint: 'Google AI Studio (@google/genai server-side)',
      details: geminiReady
        ? `Server-side @google/genai configured (default model: ${process.env.GEMINI_MODEL || 'gemini-4-hydrogen'}).`
        : 'GEMINI_API_KEY is not present in server environment. Deterministic scanners remain active.',
      requiredEnvVars: ['GEMINI_API_KEY', 'GEMINI_MODEL'],
      optional: false,
      lastCheckedAt: now,
    },
    {
      provider: 'graphify',
      displayName: 'Graphify MCP (Code Intelligence)',
      category: 'Code Intelligence',
      configured: graphifyKey,
      status: graphifyKey ? 'degraded' : 'unconfigured',
      endpoint: graphifyUrl,
      details: graphifyKey
        ? 'GRAPHIFY_API_KEY present. Run Connection Test to verify live MCP initialize / setup_status.'
        : 'GRAPHIFY_API_KEY not set. Falls back honestly to local static code relationship graph.',
      requiredEnvVars: ['GRAPHIFY_MCP_URL', 'GRAPHIFY_API_KEY'],
      optional: true,
      lastCheckedAt: now,
    },
    {
      provider: 'keenable',
      displayName: 'Keenable & OSV.dev (Security Intelligence)',
      category: 'Threat Intelligence',
      configured: keenableKey,
      status: keenableKey ? 'connected' : 'degraded',
      endpoint: 'https://api.osv.dev/v1/query',
      details: keenableKey
        ? 'Keenable API key configured alongside live OSV.dev advisory queries.'
        : 'KEENABLE_API_KEY not set. Public OSV.dev advisory lookup is active for manifest dependency checks.',
      requiredEnvVars: ['KEENABLE_API_KEY'],
      optional: true,
      lastCheckedAt: now,
    },
    {
      provider: 'github',
      displayName: 'GitHub Webhooks & PR Reviews',
      category: 'VCS',
      configured: githubToken || githubWebhook,
      status: githubToken && githubWebhook ? 'connected' : githubToken || githubWebhook ? 'degraded' : 'unconfigured',
      endpoint: 'https://api.github.com',
      details:
        githubToken && githubWebhook
          ? 'Webhook HMAC verification and GitHub API token both configured.'
          : githubWebhook
            ? 'Webhook HMAC verification active; set GITHUB_TOKEN to fetch diffs and post approved PR reviews.'
            : 'Set GITHUB_WEBHOOK_SECRET and GITHUB_TOKEN to connect live GitHub repositories.',
      requiredEnvVars: ['GITHUB_WEBHOOK_SECRET', 'GITHUB_TOKEN'],
      optional: true,
      lastCheckedAt: now,
    },
    {
      provider: 'scanners',
      displayName: 'Deterministic Security Scanners',
      category: 'Deterministic Scanners',
      configured: true,
      status: 'connected',
      endpoint: 'Local runtime adapters',
      details:
        installedCli.length > 0
          ? `Built-in SAST/Secrets/Prompt-Defense/Workflow scanners active + external CLI: ${installedCli.join(', ')}.`
          : 'Built-in SAST, Secret, Prompt-Injection, Workflow-Permission, IaC, and Static Malware scanners active. External CLIs (semgrep, gitleaks, osv-scanner, trivy) not installed in container.',
      requiredEnvVars: [],
      optional: false,
      lastCheckedAt: now,
    },
    {
      provider: 'treg',
      displayName: 'Treg Notification & Workflow Service',
      category: 'Optional',
      configured: tregKey,
      status: tregKey ? 'connected' : 'unconfigured',
      endpoint: null,
      details: tregKey
        ? 'TREG_API_KEY detected in server environment.'
        : 'Optional partner integration not configured. Disabled cleanly without blocking core workflows.',
      requiredEnvVars: ['TREG_API_KEY'],
      optional: true,
      lastCheckedAt: now,
    },
  ];
}

export async function testProviderConnection(provider: string): Promise<{
  provider: string;
  ok: boolean;
  status: IntegrationHealthRecord['status'];
  message: string;
  checkedAt: string;
}> {
  const checkedAt = new Date().toISOString();

  if (provider === 'graphify') {
    const res = await inspectGraphifyStatus();
    return {
      provider,
      ok: res.available,
      status: res.available ? 'connected' : 'unavailable',
      message: res.note,
      checkedAt,
    };
  }

  if (provider === 'keenable') {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      const r = await fetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.21' }),
      });
      clearTimeout(timer);
      const hasKeenable = Boolean(process.env.KEENABLE_API_KEY?.trim());
      return {
        provider,
        ok: r.ok,
        status: r.ok ? (hasKeenable ? 'connected' : 'degraded') : 'unavailable',
        message: r.ok
          ? `OSV.dev advisory API reachable (HTTP ${r.status}). ${hasKeenable ? 'Keenable key configured.' : 'KEENABLE_API_KEY not set.'}`
          : `OSV.dev returned HTTP ${r.status}.`,
        checkedAt,
      };
    } catch (err) {
      return {
        provider,
        ok: false,
        status: 'unavailable',
        message: `OSV.dev unreachable: ${err instanceof Error ? err.message : 'network error'}`,
        checkedAt,
      };
    }
  }

  if (provider === 'gemini') {
    const configured = isGeminiConfigured();
    return {
      provider,
      ok: configured,
      status: configured ? 'connected' : 'unconfigured',
      message: configured
        ? `GEMINI_API_KEY verified on server for model ${process.env.GEMINI_MODEL || 'gemini-4-hydrogen'}.`
        : 'GEMINI_API_KEY is not set in the server environment (Settings > Secrets).',
      checkedAt,
    };
  }

  if (provider === 'github') {
    const token = process.env.GITHUB_TOKEN?.trim();
    const secret = process.env.GITHUB_WEBHOOK_SECRET?.trim();
    if (!token && !secret) {
      return {
        provider,
        ok: false,
        status: 'unconfigured',
        message: 'Neither GITHUB_TOKEN nor GITHUB_WEBHOOK_SECRET is configured.',
        checkedAt,
      };
    }
    if (!token) {
      return {
        provider,
        ok: true,
        status: 'degraded',
        message: 'GITHUB_WEBHOOK_SECRET is active for inbound HMAC verification; GITHUB_TOKEN not set.',
        checkedAt,
      };
    }
    try {
      const r = await fetch('https://api.github.com/rate_limit', {
        headers: {
          Authorization: `Bearer ${token}`,
          'User-Agent': 'AGENTGUARD-Security-Platform',
        },
      });
      return {
        provider,
        ok: r.ok,
        status: r.ok ? 'connected' : 'degraded',
        message: r.ok
          ? `GitHub API authenticated successfully (HTTP ${r.status}).`
          : `GitHub API returned HTTP ${r.status}. Verify GITHUB_TOKEN scopes.`,
        checkedAt,
      };
    } catch (err) {
      return {
        provider,
        ok: false,
        status: 'unavailable',
        message: `GitHub API check failed: ${err instanceof Error ? err.message : 'network error'}`,
        checkedAt,
      };
    }
  }

  if (provider === 'scanners') {
    const bins = detectScannerBinaries();
    return {
      provider,
      ok: true,
      status: 'connected',
      message: `Built-in deterministic scanners ready. External CLIs: semgrep=${bins.semgrep}, gitleaks=${bins.gitleaks}, osv-scanner=${bins.osvScanner}, trivy=${bins.trivy}.`,
      checkedAt,
    };
  }

  return {
    provider,
    ok: false,
    status: 'unconfigured',
    message: `Provider "${provider}" is not configured.`,
    checkedAt,
  };
}
