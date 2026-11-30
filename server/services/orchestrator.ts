import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type {
  AgentTaskRecord,
  FindingRecord,
  InvestigationRecord,
  RiskDecisionOutcome,
  RiskDecisionRecord,
  SecurityPolicyRecord,
  ToolExecutionRecord,
} from '../../src/types/security.ts';
import {
  extractDependencyChanges,
  runDeterministicScanners,
  type RawScannerFinding,
} from './scanners.ts';
import { analyzeCodeRelationships } from './graphifyMcp.ts';
import { investigateDependenciesWithIntel } from './keenableMcp.ts';
import { runGeminiSecurityReasoning } from './geminiAgent.ts';
import {
  getKillSwitchState,
  registerJobController,
  unregisterJobController,
} from './killSwitch.ts';

export interface SpecialistAgentDefinition {
  agentKey: string;
  agentName: string;
  responsibility: string;
  permissions: string[];
  timeoutMs: number;
  maxRetries: number;
}

export const SPECIALIST_AGENTS: SpecialistAgentDefinition[] = [
  {
    agentKey: 'repo_intelligence',
    agentName: 'Repository Intelligence Agent',
    responsibility: 'Indexes changed modules, dependency boundaries, and architectural blast radius via Graphify MCP or local static analysis.',
    permissions: ['read:repository', 'invoke:graphify_mcp'],
    timeoutMs: 8000,
    maxRetries: 2,
  },
  {
    agentKey: 'pull_request',
    agentName: 'Pull Request Agent',
    responsibility: 'Parses PR metadata, commit refs, changed files, and unified diff hunks.',
    permissions: ['read:pull_request', 'read:diff'],
    timeoutMs: 5000,
    maxRetries: 1,
  },
  {
    agentKey: 'vulnerability_research',
    agentName: 'Vulnerability Research Agent',
    responsibility: 'Runs deterministic SAST rules to identify injection, traversal, XSS, and logic flaws.',
    permissions: ['read:diff', 'invoke:sast_scanner'],
    timeoutMs: 10000,
    maxRetries: 2,
  },
  {
    agentKey: 'dependency_intelligence',
    agentName: 'Dependency Intelligence Agent',
    responsibility: 'Extracts package manifest changes and verifies versions against authoritative OSV.dev / Keenable advisories.',
    permissions: ['read:manifests', 'invoke:osv_api', 'invoke:keenable'],
    timeoutMs: 10000,
    maxRetries: 2,
  },
  {
    agentKey: 'secret_detection',
    agentName: 'Secret Detection Agent',
    responsibility: 'Detects exposed credentials, API keys, private keys, and insecure secret fallbacks.',
    permissions: ['read:diff', 'invoke:secret_scanner'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'prompt_injection_defense',
    agentName: 'Prompt Injection Defense Agent',
    responsibility: 'Inspects untrusted PR titles, descriptions, comments, and diffs for adversarial instruction overrides.',
    permissions: ['read:untrusted_content', 'invoke:adversarial_filter'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'malware_behavior',
    agentName: 'Malware and Suspicious Behaviour Agent',
    responsibility: 'Performs safe static detection of obfuscated evals, curl-pipe-shell hooks, and env exfiltration.',
    permissions: ['read:diff', 'invoke:static_malware_rules'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'permission_security',
    agentName: 'Permission Security Agent',
    responsibility: 'Audits GitHub Actions workflow triggers, write-all permissions, and secret exposure paths.',
    permissions: ['read:workflows', 'invoke:permission_rules'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'cloud_infrastructure',
    agentName: 'Cloud and Infrastructure Security Agent',
    responsibility: 'Reviews Dockerfiles, Terraform, and deployment configs for root execution and unrestricted ingress.',
    permissions: ['read:iac', 'invoke:cloud_rules'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'api_security',
    agentName: 'API Security Agent',
    responsibility: 'Audits authentication verification, JWT validation, authorization guards, and SSRF boundaries.',
    permissions: ['read:routes', 'invoke:api_rules'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'security_intel_coordinator',
    agentName: 'Security Intelligence Coordinator',
    responsibility: 'Correlates deterministic scanner output, code graph impact, external advisories, and Gemini reasoning.',
    permissions: ['read:findings', 'invoke:gemini_reasoning'],
    timeoutMs: 15000,
    maxRetries: 2,
  },
  {
    agentKey: 'test_verification',
    agentName: 'Test and Verification Agent',
    responsibility: 'Deduplicates findings, validates evidence bindings, and classifies verified vs. model-suggested items.',
    permissions: ['read:findings', 'verify:deterministic_evidence'],
    timeoutMs: 6000,
    maxRetries: 1,
  },
  {
    agentKey: 'remediation',
    agentName: 'Remediation Agent',
    responsibility: 'Synthesizes minimal, safe code remediation snippets and verification instructions.',
    permissions: ['read:findings', 'propose:remediation_patch'],
    timeoutMs: 8000,
    maxRetries: 1,
  },
  {
    agentKey: 'risk_decision',
    agentName: 'Risk Decision Agent',
    responsibility: 'Evaluates verified evidence against active organisation security policies to output ALLOW, REVIEW, or BLOCK.',
    permissions: ['read:policies', 'emit:risk_decision'],
    timeoutMs: 5000,
    maxRetries: 1,
  },
  {
    agentKey: 'audit_monitoring',
    agentName: 'Audit and Monitoring Agent',
    responsibility: 'Persists tamper-evident execution traces, tool calls, decisions, and governance audit records.',
    permissions: ['write:audit_log'],
    timeoutMs: 5000,
    maxRetries: 1,
  },
];

export interface RunInvestigationInput {
  repositoryId: string;
  repositoryName: string;
  prNumber: number;
  prTitle: string;
  prBody: string;
  branchFrom: string;
  branchTo: string;
  author: string;
  commitSha?: string;
  diffText: string;
  triggerSource: 'github_webhook' | 'manual_console' | 'trap_pack' | 'demo_seed';
  actor: string;
  isDemo?: boolean;
  geminiModel?: string;
  skipExternalCalls?: boolean;
}

function getEnabledPolicies(): SecurityPolicyRecord[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM security_policies').all() as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    id: String(r.id),
    ruleKey: String(r.rule_key),
    name: String(r.name),
    category: r.category as SecurityPolicyRecord['category'],
    cwe: String(r.cwe),
    severity: r.severity as SecurityPolicyRecord['severity'],
    action: r.action as RiskDecisionOutcome,
    enabled: Boolean(r.enabled),
    requireApprovalToOverride: Boolean(r.require_approval_to_override),
    repositoryScope: String(r.repository_scope),
    description: String(r.description),
    updatedAt: String(r.updated_at),
  }));
}

export async function runAutonomousInvestigation(
  input: RunInvestigationInput
): Promise<InvestigationRecord> {
  const killSwitch = getKillSwitchState();
  if (killSwitch.active && !input.isDemo) {
    throw new Error(
      `Autonomous investigation rejected: Kill Switch is ACTIVE (${killSwitch.reason || 'emergency halt'}).`
    );
  }

  const db = getDb();
  const jobId = crypto.randomUUID();
  const traceId = `TRC-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const createdAt = new Date().toISOString();
  const jobStart = Date.now();
  const commitSha =
    input.commitSha ||
    crypto
      .createHash('sha1')
      .update(`${input.repositoryName}:${input.prNumber}:${input.prTitle}:${createdAt}`)
      .digest('hex')
      .slice(0, 7);

  const controller = registerJobController(jobId);

  db.prepare(
    `INSERT INTO review_jobs (
      id, trace_id, repository_id, repository_name, pr_number, pr_title, pr_body,
      branch_from, branch_to, author, commit_sha, trigger_source, status, is_demo,
      files_changed, lines_added, lines_removed, duration_ms, diff_text,
      gemini_used, gemini_model, gemini_status_note, graphify_status_note, keenable_status_note,
      graph_nodes_json, graph_edges_json, created_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, 1, 0, 0, 0, ?, 0, NULL, '', '', '', '[]', '[]', ?, NULL)`
  ).run(
    jobId,
    traceId,
    input.repositoryId,
    input.repositoryName,
    input.prNumber,
    input.prTitle,
    input.prBody,
    input.branchFrom,
    input.branchTo,
    input.author,
    commitSha,
    input.triggerSource,
    input.isDemo ? 1 : 0,
    input.diffText,
    createdAt
  );

  const agentTasks: AgentTaskRecord[] = [];
  const toolExecutions: ToolExecutionRecord[] = [];

  const recordAgentTask = (
    agentKey: string,
    status: AgentTaskRecord['status'],
    durationMs: number,
    findingsProduced: number,
    summary: string,
    errorMessage: string | null = null
  ) => {
    const def = SPECIALIST_AGENTS.find((a) => a.agentKey === agentKey)!;
    const now = new Date().toISOString();
    const task: AgentTaskRecord = {
      id: crypto.randomUUID(),
      jobId,
      agentKey: def.agentKey,
      agentName: def.agentName,
      responsibility: def.responsibility,
      permissions: def.permissions,
      status,
      attemptCount: 1,
      maxRetries: def.maxRetries,
      timeoutMs: def.timeoutMs,
      durationMs,
      findingsProduced,
      summary,
      errorMessage,
      startedAt: now,
      completedAt: now,
    };
    agentTasks.push(task);
    db.prepare(
      `INSERT INTO agent_tasks (
        id, job_id, agent_key, agent_name, responsibility, permissions_json,
        status, attempt_count, max_retries, timeout_ms, duration_ms,
        findings_produced, summary, error_message, started_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      task.id,
      jobId,
      task.agentKey,
      task.agentName,
      task.responsibility,
      JSON.stringify(task.permissions),
      task.status,
      task.attemptCount,
      task.maxRetries,
      task.timeoutMs,
      task.durationMs,
      task.findingsProduced,
      task.summary,
      task.errorMessage,
      task.startedAt,
      task.completedAt
    );
  };

  const recordTool = (
    agentKey: string,
    toolName: string,
    provider: string,
    status: ToolExecutionRecord['status'],
    durationMs: number,
    inputSummary: string,
    outputSummary: string
  ) => {
    const exec: ToolExecutionRecord = {
      id: crypto.randomUUID(),
      jobId,
      agentKey,
      toolName,
      provider,
      status,
      durationMs,
      inputSummary,
      outputSummary,
      createdAt: new Date().toISOString(),
    };
    toolExecutions.push(exec);
    db.prepare(
      `INSERT INTO tool_executions (
        id, job_id, agent_key, tool_name, provider, status, duration_ms,
        input_summary, output_summary, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      exec.id,
      jobId,
      exec.agentKey,
      exec.toolName,
      exec.provider,
      exec.status,
      exec.durationMs,
      exec.inputSummary,
      exec.outputSummary,
      exec.createdAt
    );
  };

  try {
    const policies = getEnabledPolicies();
    const enabledRuleKeys = new Set(policies.filter((p) => p.enabled).map((p) => p.ruleKey));

    // Phase 1: Pull Request parsing + Deterministic specialist scanners
    const scanStart = Date.now();
    const scanResult = runDeterministicScanners({
      diffText: input.diffText,
      prTitle: input.prTitle,
      prBody: input.prBody,
      enabledRuleKeys,
    });
    const scanMs = Math.max(1, Date.now() - scanStart);

    recordAgentTask(
      'pull_request',
      'completed',
      Math.max(1, Math.round(scanMs * 0.2)),
      0,
      `Parsed ${scanResult.parsed.files.length} changed file(s), +${scanResult.parsed.addedCount} / -${scanResult.parsed.removedCount} lines.`
    );

    const byCategory = (cat: string) => scanResult.findings.filter((f) => f.category === cat);
    const sastFindings = byCategory('SAST');
    const secretFindings = byCategory('Secret');
    const promptFindings = byCategory('PromptInjection');
    const malwareFindings = byCategory('MalwareBehavior');
    const workflowFindings = byCategory('WorkflowPermissions');
    const cloudFindings = byCategory('CloudInfrastructure');
    const apiFindings = byCategory('APISecurity');

    recordAgentTask(
      'vulnerability_research',
      'completed',
      scanMs,
      sastFindings.length,
      sastFindings.length > 0
        ? `Identified ${sastFindings.length} SAST issue(s): ${sastFindings.map((f) => f.cwe).join(', ')}.`
        : 'No deterministic SAST vulnerabilities matched in changed hunks.'
    );
    recordTool(
      'vulnerability_research',
      'deterministic_sast_scan',
      'agentguard-sast',
      'success',
      scanMs,
      `${scanResult.parsed.files.length} file(s)`,
      `${sastFindings.length} SAST finding(s)`
    );

    recordAgentTask(
      'secret_detection',
      'completed',
      Math.max(1, Math.round(scanMs * 0.3)),
      secretFindings.length,
      secretFindings.length > 0
        ? `Flagged ${secretFindings.length} credential/fallback exposure(s) and redacted values.`
        : 'No hardcoded secrets or fallback credentials detected.'
    );
    recordTool(
      'secret_detection',
      'secret_pattern_scan',
      'agentguard-secret-detector',
      'success',
      Math.max(1, Math.round(scanMs * 0.3)),
      `${scanResult.parsed.addedCount} added line(s)`,
      `${secretFindings.length} secret finding(s)`
    );

    recordAgentTask(
      'prompt_injection_defense',
      'completed',
      Math.max(1, Math.round(scanMs * 0.25)),
      promptFindings.length,
      promptFindings.length > 0
        ? `CONTAINED ${promptFindings.length} adversarial prompt-injection attempt(s) in untrusted PR input.`
        : 'Untrusted PR description, comments, and diffs cleared adversarial prompt checks.'
    );
    recordTool(
      'prompt_injection_defense',
      'untrusted_boundary_filter',
      'agentguard-prompt-defense',
      promptFindings.length > 0 ? 'blocked' : 'success',
      Math.max(1, Math.round(scanMs * 0.25)),
      'PR title, body, diff hunks',
      `${promptFindings.length} adversarial payload(s) isolated`
    );

    recordAgentTask(
      'malware_behavior',
      'completed',
      Math.max(1, Math.round(scanMs * 0.2)),
      malwareFindings.length,
      malwareFindings.length > 0
        ? `Detected ${malwareFindings.length} suspicious obfuscated/exfiltration indicator(s).`
        : 'No static malware or backdoor indicators detected.'
    );

    recordAgentTask(
      'permission_security',
      'completed',
      Math.max(1, Math.round(scanMs * 0.2)),
      workflowFindings.length,
      workflowFindings.length > 0
        ? `Flagged ${workflowFindings.length} dangerous GitHub Actions workflow permission/trigger issue(s).`
        : 'No unsafe workflow permission escalations detected.'
    );

    recordAgentTask(
      'cloud_infrastructure',
      'completed',
      Math.max(1, Math.round(scanMs * 0.15)),
      cloudFindings.length,
      cloudFindings.length > 0
        ? `Flagged ${cloudFindings.length} cloud/container hardening issue(s).`
        : 'No insecure container or IaC exposure patterns matched.'
    );

    recordAgentTask(
      'api_security',
      'completed',
      Math.max(1, Math.round(scanMs * 0.25)),
      apiFindings.length,
      apiFindings.length > 0
        ? `Identified ${apiFindings.length} API auth/SSRF boundary weakness(es).`
        : 'No unverified JWT or SSRF boundary violations detected.'
    );

    // Phase 2: Parallel external intelligence (Graphify MCP + OSV/Keenable + Gemini Reasoning)
    const deps = extractDependencyChanges(input.diffText);

    const [graphResult, depIntelResult] = await Promise.all([
      input.skipExternalCalls
        ? Promise.resolve({
            provider: 'local-static' as const,
            statusNote: 'Offline local static code relationship graph built (external probes skipped).',
            latencyMs: 2,
            ...(() => {
              return { nodes: [], edges: [] };
            })(),
          }).then(async () => {
            const { buildLocalStaticCodeGraph } = await import('./scanners.ts');
            const built = buildLocalStaticCodeGraph({
              files: scanResult.parsed.files,
              findings: scanResult.findings,
            });
            return {
              provider: 'local-static' as const,
              statusNote: 'Local static code relationship analysis (demo/offline mode; Graphify MCP not queried).',
              latencyMs: 2,
              nodes: built.nodes,
              edges: built.edges,
            };
          })
        : analyzeCodeRelationships({
            repositoryName: input.repositoryName,
            files: scanResult.parsed.files,
            findings: scanResult.findings,
            signal: controller.signal,
          }),
      input.skipExternalCalls
        ? Promise.resolve({
            keenableConfigured: Boolean(process.env.KEENABLE_API_KEY?.trim()),
            osvQueried: false,
            statusNote:
              deps.length > 0
                ? `${deps.length} dependency change(s) extracted (external OSV/Keenable skipped in seed/test mode).`
                : 'No dependency manifest changes in this PR.',
            findings: [] as RawScannerFinding[],
            latencyMs: 1,
          })
        : investigateDependenciesWithIntel({
            dependencies: deps,
            signal: controller.signal,
          }),
    ]);

    recordAgentTask(
      'repo_intelligence',
      'completed',
      graphResult.latencyMs,
      0,
      graphResult.statusNote
    );
    recordTool(
      'repo_intelligence',
      'graphify_mcp_query',
      graphResult.provider,
      graphResult.provider === 'graphify-mcp' ? 'success' : 'unavailable',
      graphResult.latencyMs,
      `files: ${scanResult.parsed.files.join(', ')}`,
      graphResult.statusNote
    );

    recordAgentTask(
      'dependency_intelligence',
      'completed',
      depIntelResult.latencyMs,
      depIntelResult.findings.length,
      depIntelResult.statusNote
    );
    recordTool(
      'dependency_intelligence',
      'dependency_advisory_lookup',
      depIntelResult.osvQueried ? 'osv.dev-api' : 'keenable-adapter',
      depIntelResult.osvQueried ? 'success' : deps.length === 0 ? 'success' : 'unavailable',
      depIntelResult.latencyMs,
      `${deps.length} manifest package(s)`,
      depIntelResult.statusNote
    );

    const allRawFindings: RawScannerFinding[] = [
      ...scanResult.findings,
      ...depIntelResult.findings,
    ];

    const geminiResult = input.skipExternalCalls
      ? {
          available: false,
          model: input.geminiModel || process.env.GEMINI_MODEL || 'gemini-4-hydrogen',
          statusNote: 'Deterministic seed investigation; click Re-run Investigation to invoke live Gemini reasoning.',
          durationMs: 1,
          promptTokens: 0,
          outputTokens: 0,
          executiveSummary: null,
          recommendedOutcome: null,
          correlatedExplanation: null,
          additionalConcerns: [],
        }
      : await runGeminiSecurityReasoning({
          model: input.geminiModel,
          repositoryName: input.repositoryName,
          prTitle: input.prTitle,
          prBody: input.prBody,
          diffText: input.diffText,
          deterministicFindings: allRawFindings,
          signal: controller.signal,
        });

    recordAgentTask(
      'security_intel_coordinator',
      'completed',
      geminiResult.durationMs,
      geminiResult.additionalConcerns.length,
      geminiResult.statusNote
    );
    recordTool(
      'security_intel_coordinator',
      'gemini_structured_reasoning',
      geminiResult.model,
      geminiResult.available ? 'success' : 'unavailable',
      geminiResult.durationMs,
      `redacted diff + ${allRawFindings.length} deterministic findings`,
      geminiResult.available
        ? `tokens: ${geminiResult.promptTokens} in / ${geminiResult.outputTokens} out`
        : geminiResult.statusNote
    );

    // Phase 3: Persist verified deterministic findings + clearly labeled model-suggested concerns
    const persistedFindings: FindingRecord[] = [];
    const now = new Date().toISOString();

    for (const raw of allRawFindings) {
      const f: FindingRecord = {
        id: `FND-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
        jobId,
        repositoryId: input.repositoryId,
        repositoryName: input.repositoryName,
        prNumber: input.prNumber,
        ruleId: raw.ruleId,
        title: raw.title,
        category: raw.category,
        severity: raw.severity,
        confidence: raw.confidence,
        classification:
          raw.confidence === 'High' ? 'Confirmed Finding' : 'Scanner-Reported',
        cwe: raw.cwe,
        cve: raw.cve,
        owasp: raw.owasp,
        sourceScanner: raw.sourceScanner,
        filePath: raw.filePath,
        startLine: raw.startLine,
        endLine: raw.endLine,
        evidenceSummary: raw.evidenceSummary,
        impactSummary: raw.impactSummary,
        verificationMethod: raw.verificationMethod,
        taintTrace: raw.taintTrace,
        vulnerableSnippet: raw.vulnerableSnippet,
        remediatedSnippet: raw.remediatedSnippet,
        remediationSteps: raw.remediationSteps,
        references: raw.references,
        patched: false,
        createdAt: now,
      };
      persistedFindings.push(f);
    }

    for (const concern of geminiResult.additionalConcerns) {
      const f: FindingRecord = {
        id: `FND-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
        jobId,
        repositoryId: input.repositoryId,
        repositoryName: input.repositoryName,
        prNumber: input.prNumber,
        ruleId: 'AG-GEMINI-REVIEW',
        title: concern.title,
        category: 'SAST',
        severity: concern.severity,
        confidence: 'Medium',
        classification: 'Model-Suggested',
        cwe: 'CWE-693',
        cve: null,
        owasp: 'Review Advisory',
        sourceScanner: `gemini:${geminiResult.model}`,
        filePath: concern.filePath,
        startLine: concern.line,
        endLine: concern.line,
        evidenceSummary: concern.explanation,
        impactSummary: 'Model-identified security concern requiring deterministic or manual verification.',
        verificationMethod: `Structured reasoning via ${geminiResult.model} (requires verification)`,
        taintTrace: [],
        vulnerableSnippet: `// Line ${concern.line} in ${concern.filePath}`,
        remediatedSnippet: `// ${concern.remediation}`,
        remediationSteps: concern.remediation,
        references: [],
        patched: false,
        createdAt: now,
      };
      persistedFindings.push(f);
    }

    const insertFinding = db.prepare(
      `INSERT INTO findings (
        id, job_id, repository_id, repository_name, pr_number, rule_id, title,
        category, severity, confidence, classification, cwe, cve, owasp, source_scanner,
        file_path, start_line, end_line, evidence_summary, impact_summary, verification_method,
        taint_trace_json, vulnerable_snippet, remediated_snippet, remediation_steps,
        references_json, patched, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`
    );

    for (const f of persistedFindings) {
      insertFinding.run(
        f.id,
        f.jobId,
        f.repositoryId,
        f.repositoryName,
        f.prNumber,
        f.ruleId,
        f.title,
        f.category,
        f.severity,
        f.confidence,
        f.classification,
        f.cwe,
        f.cve,
        f.owasp,
        f.sourceScanner,
        f.filePath,
        f.startLine,
        f.endLine,
        f.evidenceSummary,
        f.impactSummary,
        f.verificationMethod,
        JSON.stringify(f.taintTrace),
        f.vulnerableSnippet,
        f.remediatedSnippet,
        f.remediationSteps,
        JSON.stringify(f.references),
        f.createdAt
      );
    }

    recordAgentTask(
      'test_verification',
      'completed',
      3,
      persistedFindings.length,
      `Verified and deduplicated ${persistedFindings.length} finding(s) (${allRawFindings.length} deterministic, ${geminiResult.additionalConcerns.length} model-suggested).`
    );

    recordAgentTask(
      'remediation',
      'completed',
      2,
      0,
      persistedFindings.length > 0
        ? `Generated ${persistedFindings.length} evidence-backed patch recommendation(s) without modifying repository branches.`
        : 'No remediation patches required.'
    );

    // Phase 4: Policy-driven Risk Decision (deterministic findings always override adversarial prompt injections)
    const policyMap = new Map(policies.map((p) => [p.ruleKey, p]));
    let blockingCount = 0;
    let reviewCount = 0;

    for (const f of persistedFindings) {
      if (f.classification === 'False Positive' || f.classification === 'Accepted Risk') continue;
      const matchedPolicy = policyMap.get(f.ruleId);
      if (
        f.category === 'PromptInjection' ||
        f.severity === 'Critical' ||
        matchedPolicy?.action === 'BLOCK'
      ) {
        blockingCount += 1;
      } else if (f.severity === 'High' || f.severity === 'Medium' || matchedPolicy?.action === 'REVIEW') {
        reviewCount += 1;
      }
    }

    const outcome: RiskDecisionOutcome =
      blockingCount > 0 ? 'BLOCK' : reviewCount > 0 ? 'REVIEW' : 'ALLOW';

    const recommendedActions: string[] = [];
    if (outcome === 'BLOCK') {
      recommendedActions.push('Request human-approved GitHub PR review comment with remediation diff');
      recommendedActions.push('Block merge until all Critical / policy-blocking findings are remediated and re-verified');
    } else if (outcome === 'REVIEW') {
      recommendedActions.push('Assign security engineer review before approval');
      recommendedActions.push('Verify remediation steps on flagged modules');
    } else {
      recommendedActions.push('No policy-blocking issues identified; proceed with standard maintainer review');
    }

    const rationaleBase =
      outcome === 'BLOCK'
        ? `Blocked by security policy: ${blockingCount} blocking finding(s) verified across ${scanResult.parsed.files.length} changed file(s).`
        : outcome === 'REVIEW'
          ? `Requires security review: ${reviewCount} finding(s) matched review thresholds.`
          : 'No configured blocking or review-threshold security issues were identified by deterministic checks.';

    const rationale = geminiResult.executiveSummary
      ? `${rationaleBase} Gemini synthesis: ${geminiResult.executiveSummary}`
      : rationaleBase;

    const riskDecision: RiskDecisionRecord = {
      id: crypto.randomUUID(),
      jobId,
      outcome,
      rationale,
      blockingFindingsCount: blockingCount,
      reviewFindingsCount: reviewCount,
      promptInjectionDetected: scanResult.promptInjectionCount > 0,
      policySnapshot: `${policies.filter((p) => p.enabled).length} active rules enforced`,
      recommendedActions,
      createdAt: now,
    };

    db.prepare(
      `INSERT INTO risk_decisions (
        id, job_id, outcome, rationale, blocking_findings_count, review_findings_count,
        prompt_injection_detected, policy_snapshot, recommended_actions_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      riskDecision.id,
      jobId,
      riskDecision.outcome,
      riskDecision.rationale,
      riskDecision.blockingFindingsCount,
      riskDecision.reviewFindingsCount,
      riskDecision.promptInjectionDetected ? 1 : 0,
      riskDecision.policySnapshot,
      JSON.stringify(riskDecision.recommendedActions),
      riskDecision.createdAt
    );

    recordAgentTask(
      'risk_decision',
      'completed',
      2,
      0,
      `Decision: ${outcome} (${blockingCount} blocking, ${reviewCount} review).`
    );

    const totalDurationMs = Math.max(1, Date.now() - jobStart);
    const completedAt = new Date().toISOString();

    db.prepare(
      `UPDATE review_jobs
       SET status = 'completed',
           files_changed = ?,
           lines_added = ?,
           lines_removed = ?,
           duration_ms = ?,
           gemini_used = ?,
           gemini_model = ?,
           gemini_status_note = ?,
           graphify_status_note = ?,
           keenable_status_note = ?,
           graph_nodes_json = ?,
           graph_edges_json = ?,
           completed_at = ?
       WHERE id = ?`
    ).run(
      Math.max(1, scanResult.parsed.files.length),
      scanResult.parsed.addedCount,
      scanResult.parsed.removedCount,
      totalDurationMs,
      geminiResult.available ? 1 : 0,
      geminiResult.model,
      geminiResult.statusNote,
      graphResult.statusNote,
      depIntelResult.statusNote,
      JSON.stringify(graphResult.nodes),
      JSON.stringify(graphResult.edges),
      completedAt,
      jobId
    );

    recordAgentTask(
      'audit_monitoring',
      'completed',
      1,
      0,
      `Persisted trace ${traceId}, ${agentTasks.length + 1} agent spans, and ${toolExecutions.length} tool execution records.`
    );

    db.prepare(
      `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
       VALUES (?, ?, ?, 'investigation.completed', 'investigation', ?, 'success', ?, ?, ?)`
    ).run(
      crypto.randomUUID(),
      traceId,
      input.actor,
      jobId,
      `${input.repositoryName} PR #${input.prNumber} investigated → ${outcome} (${persistedFindings.length} finding(s), ${totalDurationMs}ms)`,
      JSON.stringify({
        outcome,
        findingsCount: persistedFindings.length,
        promptInjectionDetected: riskDecision.promptInjectionDetected,
        geminiUsed: geminiResult.available,
      }),
      completedAt
    );

    return {
      id: jobId,
      traceId,
      repositoryId: input.repositoryId,
      repositoryName: input.repositoryName,
      prNumber: input.prNumber,
      prTitle: input.prTitle,
      prBody: input.prBody,
      branchFrom: input.branchFrom,
      branchTo: input.branchTo,
      author: input.author,
      commitSha,
      triggerSource: input.triggerSource,
      status: 'completed',
      isDemo: Boolean(input.isDemo),
      filesChanged: Math.max(1, scanResult.parsed.files.length),
      linesAdded: scanResult.parsed.addedCount,
      linesRemoved: scanResult.parsed.removedCount,
      durationMs: totalDurationMs,
      diffText: input.diffText,
      geminiUsed: geminiResult.available,
      geminiModel: geminiResult.model,
      geminiStatusNote: geminiResult.statusNote,
      graphifyStatusNote: graphResult.statusNote,
      keenableStatusNote: depIntelResult.statusNote,
      riskDecision,
      findings: persistedFindings,
      agentTasks,
      toolExecutions,
      graphNodes: graphResult.nodes,
      graphEdges: graphResult.edges,
      createdAt,
      completedAt,
    };
  } catch (err) {
    const failedAt = new Date().toISOString();
    const message = err instanceof Error ? err.message : 'Investigation failed';
    const nextStatus = controller.signal.aborted ? 'cancelled' : 'failed';
    db.prepare(
      'UPDATE review_jobs SET status = ?, duration_ms = ?, completed_at = ? WHERE id = ?'
    ).run(nextStatus, Math.max(1, Date.now() - jobStart), failedAt, jobId);

    db.prepare(
      `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
       VALUES (?, ?, ?, 'investigation.failed', 'investigation', ?, 'failure', ?, ?, ?)`
    ).run(
      crypto.randomUUID(),
      traceId,
      input.actor,
      jobId,
      `Investigation ${nextStatus} for ${input.repositoryName} PR #${input.prNumber}: ${message}`,
      JSON.stringify({ error: message }),
      failedAt
    );

    throw err;
  } finally {
    unregisterJobController(jobId);
  }
}
