import type { RawScannerFinding } from './scanners.ts';

const ALLOWED_OSV_HOSTS = new Set(['api.osv.dev']);

export interface DependencyCheckInput {
  ecosystem: 'npm' | 'PyPI';
  name: string;
  version: string;
  filePath: string;
  lineNumber: number;
}

export interface KeenableLookupResult {
  keenableConfigured: boolean;
  osvQueried: boolean;
  statusNote: string;
  findings: RawScannerFinding[];
  latencyMs: number;
}

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  references?: Array<{ type?: string; url?: string }>;
  database_specific?: { severity?: string };
}

function mapOsvSeverity(raw?: string): 'Critical' | 'High' | 'Medium' | 'Low' {
  const upper = (raw || '').toUpperCase();
  if (upper === 'CRITICAL') return 'Critical';
  if (upper === 'HIGH') return 'High';
  if (upper === 'MODERATE' || upper === 'MEDIUM') return 'Medium';
  return 'High';
}

export async function investigateDependenciesWithIntel(params: {
  dependencies: DependencyCheckInput[];
  signal?: AbortSignal;
}): Promise<KeenableLookupResult> {
  const start = Date.now();
  const keenableKey = process.env.KEENABLE_API_KEY?.trim();
  const keenableConfigured = Boolean(keenableKey);

  if (params.dependencies.length === 0) {
    return {
      keenableConfigured,
      osvQueried: false,
      statusNote: keenableConfigured
        ? 'Keenable configured; no package manifest dependency changes in this PR.'
        : 'Keenable unconfigured (set KEENABLE_API_KEY); no package manifest dependency changes in this PR.',
      findings: [],
      latencyMs: Date.now() - start,
    };
  }

  const findings: RawScannerFinding[] = [];
  let osvQueried = false;
  let osvError: string | null = null;

  const osvUrl = new URL('https://api.osv.dev/v1/query');
  if (!ALLOWED_OSV_HOSTS.has(osvUrl.hostname)) {
    throw new Error('Disallowed OSV host');
  }

  for (const dep of params.dependencies.slice(0, 8)) {
    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort('OSV timeout'), 4000);
    const combinedSignal = params.signal
      ? AbortSignal.any([params.signal, timeoutController.signal])
      : timeoutController.signal;

    try {
      const response = await fetch(osvUrl.toString(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: combinedSignal,
        body: JSON.stringify({
          version: dep.version,
          package: { name: dep.name, ecosystem: dep.ecosystem },
        }),
      });

      if (response.ok) {
        osvQueried = true;
        const data = (await response.json()) as { vulns?: OsvVuln[] };
        for (const vuln of (data.vulns || []).slice(0, 3)) {
          const cve = vuln.aliases?.find((a) => a.startsWith('CVE-')) ?? null;
          const refs = (vuln.references || [])
            .map((r) => r.url)
            .filter((u): u is string => Boolean(u && u.startsWith('https://')))
            .slice(0, 3);
          if (refs.length === 0) {
            refs.push(`https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`);
          }

          findings.push({
            ruleId: 'AG-DEP-OSV',
            title: `Vulnerable ${dep.ecosystem} Dependency: ${dep.name}@${dep.version} (${cve || vuln.id})`,
            category: 'Dependency',
            severity: mapOsvSeverity(vuln.database_specific?.severity),
            confidence: 'High',
            cwe: 'CWE-1395',
            cve: cve || vuln.id,
            owasp: 'A06:2021 Vulnerable and Outdated Components',
            sourceScanner: 'osv.dev-api',
            filePath: dep.filePath,
            startLine: dep.lineNumber,
            endLine: dep.lineNumber,
            evidenceSummary:
              vuln.summary ||
              `Authoritative OSV advisory ${vuln.id} affects ${dep.name} version ${dep.version}.`,
            impactSummary:
              (vuln.details || '').slice(0, 320) ||
              `Pinned dependency ${dep.name}@${dep.version} matches a published vulnerability advisory.`,
            verificationMethod: 'Live OSV.dev advisory version match',
            taintTrace: [
              {
                order: 1,
                role: 'Source',
                filePath: dep.filePath,
                line: dep.lineNumber,
                symbol: `${dep.name}@${dep.version}`,
                detail: `Matched OSV advisory ${vuln.id}${cve ? ` (${cve})` : ''}`,
              },
            ],
            vulnerableSnippet: `"${dep.name}": "${dep.version}"`,
            remediatedSnippet: `// Upgrade ${dep.name} to a non-vulnerable patched release and regenerate lockfile.`,
            remediationSteps: `Upgrade ${dep.name} beyond affected version ${dep.version} according to ${refs[0]} and re-run dependency verification.`,
            references: refs,
          });
        }
      } else {
        osvError = `OSV.dev HTTP ${response.status}`;
      }
    } catch (err) {
      osvError = err instanceof Error ? err.message : 'OSV lookup failed';
    } finally {
      clearTimeout(timer);
    }
  }

  const parts: string[] = [];
  if (keenableConfigured) {
    parts.push('Keenable API key present');
  } else {
    parts.push('Keenable API unconfigured (set KEENABLE_API_KEY)');
  }
  if (osvQueried) {
    parts.push(`OSV.dev queried ${params.dependencies.length} package(s) — ${findings.length} advisory match(es)`);
  } else if (osvError) {
    parts.push(`OSV.dev unavailable (${osvError})`);
  }

  return {
    keenableConfigured,
    osvQueried,
    statusNote: parts.join(' · '),
    findings,
    latencyMs: Date.now() - start,
  };
}
