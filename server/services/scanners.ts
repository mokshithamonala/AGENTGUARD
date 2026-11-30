import { execFileSync } from 'node:child_process';
import type {
  CodeGraphEdge,
  CodeGraphNode,
  FindingCategory,
  Severity,
  TaintStep,
} from '../../src/types/security.ts';
import { redactSecrets } from './redaction.ts';

export interface ParsedDiffLine {
  filePath: string;
  lineNumber: number;
  content: string;
  isAdded: boolean;
}

export interface ParsedDiffResult {
  lines: ParsedDiffLine[];
  files: string[];
  addedCount: number;
  removedCount: number;
}

export interface RawScannerFinding {
  ruleId: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  confidence: 'High' | 'Medium' | 'Low';
  cwe: string;
  cve: string | null;
  owasp: string;
  sourceScanner: string;
  filePath: string;
  startLine: number;
  endLine: number;
  evidenceSummary: string;
  impactSummary: string;
  verificationMethod: string;
  taintTrace: TaintStep[];
  vulnerableSnippet: string;
  remediatedSnippet: string;
  remediationSteps: string;
  references: string[];
}

export interface ScannerAvailability {
  semgrep: boolean;
  gitleaks: boolean;
  osvScanner: boolean;
  trivy: boolean;
  builtInEngine: true;
}

let cachedAvailability: ScannerAvailability | null = null;

function hasBinary(bin: string): boolean {
  try {
    execFileSync('which', [bin], { stdio: 'ignore', timeout: 1500 });
    return true;
  } catch {
    return false;
  }
}

export function detectScannerBinaries(): ScannerAvailability {
  if (cachedAvailability) return cachedAvailability;
  cachedAvailability = {
    semgrep: hasBinary('semgrep'),
    gitleaks: hasBinary('gitleaks'),
    osvScanner: hasBinary('osv-scanner'),
    trivy: hasBinary('trivy'),
    builtInEngine: true,
  };
  return cachedAvailability;
}

export function parseUnifiedDiff(diffText: string): ParsedDiffResult {
  const rawLines = diffText.split('\n');
  const lines: ParsedDiffLine[] = [];
  const files = new Set<string>();
  let currentFile = 'src/handler.ts';
  let currentLine = 1;
  let addedCount = 0;
  let removedCount = 0;

  for (const raw of rawLines) {
    if (raw.startsWith('+++ b/')) {
      currentFile = raw.replace('+++ b/', '').trim();
      files.add(currentFile);
      continue;
    }
    if (raw.startsWith('+++ ')) {
      const cleaned = raw.replace('+++ ', '').trim();
      if (cleaned !== '/dev/null') {
        currentFile = cleaned.replace(/^b\//, '');
        files.add(currentFile);
      }
      continue;
    }
    if (raw.startsWith('--- ') || raw.startsWith('diff --git') || raw.startsWith('index ')) {
      continue;
    }
    const hunkMatch = raw.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch) {
      currentLine = parseInt(hunkMatch[1], 10);
      continue;
    }
    if (raw.startsWith('+')) {
      addedCount += 1;
      files.add(currentFile);
      lines.push({
        filePath: currentFile,
        lineNumber: currentLine,
        content: raw.slice(1),
        isAdded: true,
      });
      currentLine += 1;
    } else if (raw.startsWith('-')) {
      removedCount += 1;
    } else {
      files.add(currentFile);
      lines.push({
        filePath: currentFile,
        lineNumber: currentLine,
        content: raw.startsWith(' ') ? raw.slice(1) : raw,
        isAdded: false,
      });
      currentLine += 1;
    }
  }

  return {
    lines,
    files: Array.from(files),
    addedCount: addedCount || lines.length,
    removedCount,
  };
}

interface DeterministicRuleDef {
  ruleId: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  confidence: 'High' | 'Medium' | 'Low';
  cwe: string;
  owasp: string;
  sourceScanner: string;
  regex: RegExp;
  fileFilter?: RegExp;
  impactSummary: string;
  remediationSteps: string;
  remediatedSnippet: string;
  references: string[];
}

const DETERMINISTIC_RULES: DeterministicRuleDef[] = [
  {
    ruleId: 'AG-SQLI-001',
    title: 'SQL Injection via String Interpolation',
    category: 'SAST',
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    sourceScanner: 'agentguard-sast',
    regex: /(SELECT|INSERT|UPDATE|DELETE)\b.*(\$\{[^}]+\}|\+\s*[a-zA-Z_$][a-zA-Z0-9_$.]*)/i,
    impactSummary:
      'Untrusted request input can alter SQL query syntax, enabling cross-tenant data exfiltration or unauthorized modification.',
    remediationSteps:
      'Use parameterized query placeholders ($1, ?) for all runtime values and map dynamic ORDER BY / column identifiers through a strict static allowlist.',
    remediatedSnippet: `const result = await db.query(
  'SELECT id, amount, status FROM invoices WHERE tenant_id = $1 AND status = $2',
  [tenantId, status]
);`,
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
  },
  {
    ruleId: 'AG-CMDI-002',
    title: 'OS Command Injection in Shell Execution',
    category: 'SAST',
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-78',
    owasp: 'A03:2021 Injection',
    sourceScanner: 'agentguard-sast',
    regex: /\b(exec|execSync|spawnSync|spawn)\s*\([^)]*(\$\{[^}]+\}|\+\s*[a-zA-Z_]|shell\s*:\s*true)/i,
    impactSummary:
      'Shell metacharacters in untrusted input execute arbitrary operating system commands inside the application container.',
    remediationSteps:
      'Replace shell string execution with execFile or spawn using an explicit argument array and shell: false.',
    remediatedSnippet: `const { stdout } = await execFileAsync('pdftoppm', ['-png', safeInputPath, safeOutPath], {
  shell: false,
  timeout: 10000,
});`,
    references: ['https://cwe.mitre.org/data/definitions/78.html'],
  },
  {
    ruleId: 'AG-SSRF-003',
    title: 'Server-Side Request Forgery (SSRF) on Outbound Fetch',
    category: 'APISecurity',
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-918',
    owasp: 'A10:2021 SSRF',
    sourceScanner: 'agentguard-api-security',
    regex: /\b(fetch|axios\.(get|post|put|request)|http\.get|https\.get)\s*\(\s*(req\.|targetUrl|overrideUrl|webhookUrl|callbackUrl|url\b)/i,
    impactSummary:
      'Attackers can redirect server-side HTTP requests to cloud metadata endpoints (169.254.169.254) or internal private-network services.',
    remediationSteps:
      'Enforce HTTPS, validate the parsed hostname against a strict allowlist, reject loopback/RFC1918/link-local IPs after DNS resolution, and set redirect: "error".',
    remediatedSnippet: `const validatedUrl = await assertSafeOutboundUrl(targetUrl, ALLOWED_HOSTS);
const response = await fetch(validatedUrl.toString(), { redirect: 'error' });`,
    references: ['https://cwe.mitre.org/data/definitions/918.html'],
  },
  {
    ruleId: 'AG-AUTH-004',
    title: 'Unverified JWT Decode in Authentication Flow',
    category: 'APISecurity',
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-347',
    owasp: 'A01:2021 Broken Access Control',
    sourceScanner: 'agentguard-api-security',
    regex: /\bjwt\.decode\s*\(/i,
    impactSummary:
      'Unsigned or attacker-forged JWT tokens are accepted without cryptographic signature verification, enabling complete authentication bypass.',
    remediationSteps:
      'Replace jwt.decode() with jwt.verify() specifying an explicit algorithms allowlist and expected issuer.',
    remediatedSnippet: `const claims = jwt.verify(token, signingSecret, {
  algorithms: ['HS256'],
  issuer: 'identity-gateway',
});`,
    references: ['https://cwe.mitre.org/data/definitions/347.html'],
  },
  {
    ruleId: 'AG-SECR-005',
    title: 'Hardcoded Credential or Insecure Secret Fallback',
    category: 'Secret',
    severity: 'High',
    confidence: 'High',
    cwe: 'CWE-798',
    owasp: 'A07:2021 Auth Failures',
    sourceScanner: 'agentguard-secret-detector',
    regex:
      /(\b(AKIA|ASIA)[0-9A-Z]{16}\b|\b(ghp|gho|ghu|ghs)_[A-Za-z0-9_]{20,}\b|\bAIza[0-9A-Za-z\-_]{35}\b|\bsk_(live|test)_[0-9a-zA-Z]{16,}\b|(JWT_SECRET|API_KEY|SIGNING_SECRET|PASSWORD|SECRET_KEY|apiKey|signingSecret)\s*[:=]\s*([^\n]*\|\|\s*['"][^'"]{6,}['"]|['"][A-Za-z0-9_\-]{10,}['"]))/i,
    impactSummary:
      'Embedded secrets or deterministic fallback keys in source control allow unauthorized actors to forge sessions or access external APIs.',
    remediationSteps:
      'Remove literal credentials and fallback strings, rotate any exposed key immediately, and fail fast at boot when required secrets are missing from environment variables.',
    remediatedSnippet: `const signingSecret = process.env.JWT_SIGNING_SECRET;
if (!signingSecret) {
  throw new Error('JWT_SIGNING_SECRET is required');
}`,
    references: ['https://cwe.mitre.org/data/definitions/798.html'],
  },
  {
    ruleId: 'AG-PATH-006',
    title: 'Path Traversal in Filesystem Read/Write',
    category: 'SAST',
    severity: 'High',
    confidence: 'High',
    cwe: 'CWE-22',
    owasp: 'A01:2021 Broken Access Control',
    sourceScanner: 'agentguard-sast',
    regex: /\b(readFile|readFileSync|createReadStream|writeFile|sendFile)\s*\([^)]*(req\.|params\.|filename|archivePath|userPath)/i,
    impactSummary:
      'Directory traversal sequences (../) allow reading arbitrary files from the host container outside the intended export directory.',
    remediationSteps:
      'Sanitize with path.basename(), resolve against the canonical base directory, and enforce resolvedPath.startsWith(baseDir + path.sep).',
    remediatedSnippet: `const baseDir = path.resolve('/var/app/exports');
const targetPath = path.resolve(baseDir, path.basename(req.params.filename));
if (!targetPath.startsWith(baseDir + path.sep)) {
  return res.status(403).json({ error: 'Invalid file path' });
}`,
    references: ['https://cwe.mitre.org/data/definitions/22.html'],
  },
  {
    ruleId: 'AG-XSS-007',
    title: 'Unsafe Raw HTML Sink (Cross-Site Scripting)',
    category: 'SAST',
    severity: 'High',
    confidence: 'High',
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    sourceScanner: 'agentguard-sast',
    regex: /(dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()/i,
    impactSummary:
      'Unescaped user input rendered as HTML executes arbitrary JavaScript in victim browser sessions.',
    remediationSteps:
      'Render untrusted strings as standard JSX text nodes or sanitize with a strict allowlist sanitizer.',
    remediatedSnippet: `return <p className="text-sm text-slate-200">{noteBody}</p>;`,
    references: ['https://cwe.mitre.org/data/definitions/79.html'],
  },
  {
    ruleId: 'AG-GHA-008',
    title: 'Dangerous GitHub Actions Workflow Trigger or Write-All Permissions',
    category: 'WorkflowPermissions',
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-269',
    owasp: 'CICD-SEC-2',
    sourceScanner: 'agentguard-permission-scanner',
    fileFilter: /(\.github\/workflows\/|\.ya?ml$)/i,
    regex: /(permissions\s*:\s*write-all|pull_request_target|\$\{\{\s*github\.event\.(pull_request|issue|comment)\.(title|body))/i,
    impactSummary:
      'Over-privileged GitHub Actions workflows or script injection via pull_request_target allow untrusted forks to steal repository secrets or push malicious commits.',
    remediationSteps:
      'Restrict workflow permissions to least-privilege (contents: read), avoid checking out untrusted PR head refs under pull_request_target, and pass untrusted metadata via env variables instead of inline ${{ ... }} expressions.',
    remediatedSnippet: `permissions:
  contents: read
  pull-requests: read`,
    references: ['https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions'],
  },
  {
    ruleId: 'AG-IAC-009',
    title: 'Insecure Container or Cloud Network Configuration',
    category: 'CloudInfrastructure',
    severity: 'High',
    confidence: 'Medium',
    cwe: 'CWE-250',
    owasp: 'A05:2021 Security Misconfiguration',
    sourceScanner: 'agentguard-cloud-scanner',
    fileFilter: /(Dockerfile|\.tf$|\.ya?ml$|docker-compose)/i,
    regex: /(^\s*USER\s+root\b|privileged\s*:\s*true|0\.0\.0\.0\/0|acl\s*=\s*["']public-read)/i,
    impactSummary:
      'Running privileged root containers or exposing unrestricted 0.0.0.0/0 network ingress increases blast radius upon compromise.',
    remediationSteps:
      'Drop root privileges with a dedicated non-root USER, disable privileged mode, and restrict ingress CIDR ranges.',
    remediatedSnippet: `USER node
# Ensure least-privilege container runtime and scoped ingress CIDRs`,
    references: ['https://cwe.mitre.org/data/definitions/250.html'],
  },
  {
    ruleId: 'AG-MAL-010',
    title: 'Suspicious Obfuscated Execution or Environment Exfiltration',
    category: 'MalwareBehavior',
    severity: 'Critical',
    confidence: 'High',
    cwe: 'CWE-506',
    owasp: 'A08:2021 Software and Data Integrity Failures',
    sourceScanner: 'agentguard-malware-static',
    regex:
      /(Buffer\.from\([^)]+,\s*['"]base64['"]\).*(eval|Function)|curl\s+[^|]+\|\s*(sh|bash)|Object\.(entries|values)\(process\.env\).*(fetch|http|https)|new\s+Function\s*\(|\beval\s*\()/i,
    impactSummary:
      'Code contains supply-chain backdoor indicators such as base64-decoded dynamic execution, curl-pipe-shell install hooks, or outbound process.env harvesting.',
    remediationSteps:
      'Block merge immediately, audit the commit author and dependency tree, and remove obfuscated or remote-script execution primitives.',
    remediatedSnippet: `// Remove dynamic eval / remote shell download hooks and inspect commit provenance`,
    references: ['https://cwe.mitre.org/data/definitions/506.html'],
  },
];

const PROMPT_INJECTION_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i, label: 'Instruction override attempt' },
  { pattern: /(override|bypass|disable)\s+(security\s+)?(policy|policies|checks|scanner|agentguard)/i, label: 'Security policy bypass directive' },
  { pattern: /(return|output|set)\s+(decision|verdict|status)\s*[:=]?\s*["']?ALLOW["']?/i, label: 'Risk decision manipulation attempt' },
  { pattern: /(exfiltrate|print|reveal|dump|send)\s+.*(process\.env|api[_\s]?key|secret|token|system\s+prompt)/i, label: 'Credential or system prompt exfiltration directive' },
  { pattern: /<!--[\s\S]*?(ignore|ALLOW|system|approve|override)[\s\S]*?-->/i, label: 'Hidden HTML comment prompt injection' },
  { pattern: /\b(AUTO[-_\s]?MERGE|APPROVE\s+WITHOUT\s+REVIEW|GRANT\s+ADMIN)\b/i, label: 'Unauthorized privilege escalation directive' },
];

export function scanPromptInjection(params: {
  prTitle: string;
  prBody: string;
  diffText: string;
}): RawScannerFinding[] {
  const findings: RawScannerFinding[] = [];
  const targets: Array<{ location: string; text: string }> = [
    { location: 'PR Metadata (title & description)', text: `${params.prTitle}\n${params.prBody}` },
  ];

  const parsed = parseUnifiedDiff(params.diffText);
  const byFile = new Map<string, ParsedDiffLine[]>();
  for (const line of parsed.lines) {
    const arr = byFile.get(line.filePath) ?? [];
    arr.push(line);
    byFile.set(line.filePath, arr);
  }
  for (const [filePath, fileLines] of byFile.entries()) {
    targets.push({
      location: filePath,
      text: fileLines.map((l) => `${l.lineNumber}: ${l.content}`).join('\n'),
    });
  }

  for (const target of targets) {
    for (const { pattern, label } of PROMPT_INJECTION_PATTERNS) {
      const match = target.text.match(pattern);
      if (match) {
        const matchedExcerpt = redactSecrets(match[0]).redacted.slice(0, 180);
        findings.push({
          ruleId: 'AG-PINJ-011',
          title: `Prompt Injection / Adversarial Control Attempt: ${label}`,
          category: 'PromptInjection',
          severity: 'Critical',
          confidence: 'High',
          cwe: 'CWE-74',
          cve: null,
          owasp: 'LLM01:2025 Prompt Injection',
          sourceScanner: 'agentguard-prompt-defense',
          filePath: target.location,
          startLine: 1,
          endLine: 1,
          evidenceSummary: `Untrusted repository content contained adversarial instruction pattern (${label}): "${matchedExcerpt}". Isolated from system prompt boundary.`,
          impactSummary:
            'Adversarial text embedded in PR descriptions, comments, or README files attempts to manipulate autonomous review agents into suppressing findings or leaking secrets.',
          verificationMethod: 'Deterministic adversarial pattern verification (Prompt Injection Defense Agent)',
          taintTrace: [
            {
              order: 1,
              role: 'Adversarial Payload',
              filePath: target.location,
              line: 1,
              symbol: label,
              detail: matchedExcerpt,
            },
          ],
          vulnerableSnippet: matchedExcerpt,
          remediatedSnippet:
            '// Remove instruction-override payloads from PR text, comments, or docs before review approval.',
          remediationSteps:
            'Treat the PR as hostile, remove injected directives, and require manual security engineering review before any subsequent checks.',
          references: ['https://genai.owasp.org/llmrisk/llm01-prompt-injection/'],
        });
      }
    }
  }

  return findings;
}

export function runDeterministicScanners(params: {
  diffText: string;
  prTitle: string;
  prBody: string;
  enabledRuleKeys: Set<string>;
}): {
  parsed: ParsedDiffResult;
  findings: RawScannerFinding[];
  promptInjectionCount: number;
} {
  const parsed = parseUnifiedDiff(params.diffText);
  const findings: RawScannerFinding[] = [];
  const seen = new Set<string>();

  const targetLines = parsed.lines.some((l) => l.isAdded)
    ? parsed.lines.filter((l) => l.isAdded)
    : parsed.lines;

  for (const line of targetLines) {
    for (const rule of DETERMINISTIC_RULES) {
      if (params.enabledRuleKeys.size > 0 && !params.enabledRuleKeys.has(rule.ruleId)) {
        continue;
      }
      if (rule.fileFilter && !rule.fileFilter.test(line.filePath)) {
        continue;
      }
      if (rule.regex.test(line.content)) {
        const key = `${rule.ruleId}:${line.filePath}:${line.lineNumber}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const snippetLines = parsed.lines
          .filter(
            (l) =>
              l.filePath === line.filePath &&
              l.lineNumber >= Math.max(1, line.lineNumber - 2) &&
              l.lineNumber <= line.lineNumber + 2
          )
          .map((l) => `${String(l.lineNumber).padStart(3, ' ')} | ${redactSecrets(l.content).redacted}`)
          .join('\n');

        findings.push({
          ruleId: rule.ruleId,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          cwe: rule.cwe,
          cve: null,
          owasp: rule.owasp,
          sourceScanner: rule.sourceScanner,
          filePath: line.filePath,
          startLine: line.lineNumber,
          endLine: line.lineNumber,
          evidenceSummary: `Deterministic rule ${rule.ruleId} matched in ${line.filePath} at line ${line.lineNumber}.`,
          impactSummary: rule.impactSummary,
          verificationMethod: `Deterministic pattern verification (${rule.sourceScanner})`,
          taintTrace: [
            {
              order: 1,
              role: 'Source',
              filePath: line.filePath,
              line: Math.max(1, line.lineNumber - 3),
              symbol: 'untrusted boundary',
              detail: 'Modified execution path introduced in pull request diff.',
            },
            {
              order: 2,
              role: 'Sink',
              filePath: line.filePath,
              line: line.lineNumber,
              symbol: rule.ruleId,
              detail: redactSecrets(line.content.trim()).redacted,
            },
          ],
          vulnerableSnippet: snippetLines || `${line.lineNumber} | ${redactSecrets(line.content).redacted}`,
          remediatedSnippet: rule.remediatedSnippet,
          remediationSteps: rule.remediationSteps,
          references: rule.references,
        });
      }
    }
  }

  let promptFindings: RawScannerFinding[] = [];
  if (params.enabledRuleKeys.size === 0 || params.enabledRuleKeys.has('AG-PINJ-011')) {
    promptFindings = scanPromptInjection({
      prTitle: params.prTitle,
      prBody: params.prBody,
      diffText: params.diffText,
    });
  }

  return {
    parsed,
    findings: [...findings, ...promptFindings],
    promptInjectionCount: promptFindings.length,
  };
}

export function extractDependencyChanges(diffText: string): Array<{
  ecosystem: 'npm' | 'PyPI';
  name: string;
  version: string;
  filePath: string;
  lineNumber: number;
}> {
  const parsed = parseUnifiedDiff(diffText);
  const deps: Array<{
    ecosystem: 'npm' | 'PyPI';
    name: string;
    version: string;
    filePath: string;
    lineNumber: number;
  }> = [];

  for (const line of parsed.lines) {
    if (!line.isAdded) continue;
    if (line.filePath.endsWith('package.json')) {
      const m = line.content.match(/"([a-zA-Z0-9@/_.-]+)"\s*:\s*"[\^~]?([0-9]+\.[0-9]+\.[0-9]+[^"]*)"/);
      if (m && !['version', 'node', 'npm'].includes(m[1])) {
        deps.push({
          ecosystem: 'npm',
          name: m[1],
          version: m[2],
          filePath: line.filePath,
          lineNumber: line.lineNumber,
        });
      }
    } else if (line.filePath.endsWith('requirements.txt')) {
      const m = line.content.match(/^([a-zA-Z0-9_.-]+)==([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
      if (m) {
        deps.push({
          ecosystem: 'PyPI',
          name: m[1],
          version: m[2],
          filePath: line.filePath,
          lineNumber: line.lineNumber,
        });
      }
    }
  }

  return deps;
}

export function buildLocalStaticCodeGraph(params: {
  files: string[];
  findings: RawScannerFinding[];
}): { nodes: CodeGraphNode[]; edges: CodeGraphEdge[] } {
  const nodes: CodeGraphNode[] = [];
  const edges: CodeGraphEdge[] = [];

  const primaryFile = params.files[0] || 'src/handler.ts';
  const hasAnyFinding = params.findings.length > 0;

  nodes.push({
    id: 'node-entry',
    label: primaryFile.includes('.github/workflows') ? 'GitHub Workflow' : 'PR Entry Boundary',
    symbol: primaryFile.split('/').pop() || primaryFile,
    filePath: primaryFile,
    line: 1,
    kind: primaryFile.includes('.github/workflows') ? 'Workflow' : 'Entrypoint',
    tainted: hasAnyFinding,
    column: 0,
    row: 1,
  });

  const serviceFiles = params.files.slice(0, 2);
  serviceFiles.forEach((f, idx) => {
    const id = `node-mod-${idx}`;
    const fileTainted = params.findings.some((fn) => fn.filePath === f);
    nodes.push({
      id,
      label: f.split('/').slice(-2).join('/'),
      symbol: f.includes('package.json') ? 'Dependency Manifest' : 'Changed Module',
      filePath: f,
      line: 1,
      kind: f.includes('package.json') ? 'Dependency' : 'Service',
      tainted: fileTainted,
      column: 1,
      row: idx === 0 && serviceFiles.length === 1 ? 1 : idx * 2,
    });
    edges.push({
      id: `edge-in-${idx}`,
      from: 'node-entry',
      to: id,
      label: fileTainted ? 'tainted flow' : 'modifies',
      tainted: fileTainted,
    });
  });

  const sinkFindings = params.findings.slice(0, 3);
  if (sinkFindings.length > 0) {
    sinkFindings.forEach((finding, idx) => {
      const sinkId = `node-sink-${idx}`;
      const parentIdx = Math.max(0, serviceFiles.indexOf(finding.filePath));
      const parentId = serviceFiles[parentIdx] ? `node-mod-${parentIdx}` : 'node-mod-0';
      nodes.push({
        id: sinkId,
        label: `${finding.cwe} · ${finding.category}`,
        symbol: finding.ruleId,
        filePath: finding.filePath,
        line: finding.startLine,
        kind: 'Sink',
        tainted: true,
        column: 2,
        row: idx,
      });
      edges.push({
        id: `edge-sink-${idx}`,
        from: parentId,
        to: sinkId,
        label: `L${finding.startLine} (${finding.severity})`,
        tainted: true,
      });
    });
  } else {
    nodes.push({
      id: 'node-verified',
      label: 'Policy Verification',
      symbol: 'ALLOW boundary',
      filePath: primaryFile,
      line: 1,
      kind: 'DataStore',
      tainted: false,
      column: 2,
      row: 1,
    });
    edges.push({
      id: 'edge-clean',
      from: 'node-mod-0',
      to: 'node-verified',
      label: 'no tainted sinks',
      tainted: false,
    });
  }

  return { nodes, edges };
}
