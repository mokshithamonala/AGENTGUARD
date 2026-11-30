import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

let dbInstance: DatabaseSync | null = null;

function resolveDbPath(): string {
  const url = process.env.DATABASE_URL?.trim();
  if (url === ':memory:' || process.env.AGENTGUARD_TEST_DB === ':memory:') {
    return ':memory:';
  }
  if (url && url.startsWith('sqlite://')) {
    const filePath = url.replace('sqlite://', '');
    const resolved = path.resolve(process.cwd(), filePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    return resolved;
  }
  const defaultPath = path.resolve(process.cwd(), 'data', 'agentguard.db');
  fs.mkdirSync(path.dirname(defaultPath), { recursive: true });
  return defaultPath;
}

export function getDb(): DatabaseSync {
  if (dbInstance) return dbInstance;
  const dbPath = resolveDbPath();
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');
  initSchema(db);
  dbInstance = db;
  return db;
}

export function resetDbForTests(): void {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

function initSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS organisations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL,
      organisation_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (organisation_id) REFERENCES organisations(id)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      organisation_id TEXT NOT NULL,
      full_name TEXT NOT NULL UNIQUE,
      default_branch TEXT NOT NULL DEFAULT 'main',
      language TEXT NOT NULL DEFAULT 'TypeScript',
      index_status TEXT NOT NULL DEFAULT 'local-indexed',
      index_provider TEXT NOT NULL DEFAULT 'local-static',
      last_indexed_at TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (organisation_id) REFERENCES organisations(id)
    );

    CREATE TABLE IF NOT EXISTS review_jobs (
      id TEXT PRIMARY KEY,
      trace_id TEXT NOT NULL UNIQUE,
      repository_id TEXT NOT NULL,
      repository_name TEXT NOT NULL,
      pr_number INTEGER NOT NULL,
      pr_title TEXT NOT NULL,
      pr_body TEXT NOT NULL DEFAULT '',
      branch_from TEXT NOT NULL,
      branch_to TEXT NOT NULL,
      author TEXT NOT NULL,
      commit_sha TEXT NOT NULL,
      trigger_source TEXT NOT NULL,
      status TEXT NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 0,
      files_changed INTEGER NOT NULL DEFAULT 1,
      lines_added INTEGER NOT NULL DEFAULT 0,
      lines_removed INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      diff_text TEXT NOT NULL,
      gemini_used INTEGER NOT NULL DEFAULT 0,
      gemini_model TEXT,
      gemini_status_note TEXT NOT NULL DEFAULT '',
      graphify_status_note TEXT NOT NULL DEFAULT '',
      keenable_status_note TEXT NOT NULL DEFAULT '',
      graph_nodes_json TEXT NOT NULL DEFAULT '[]',
      graph_edges_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      completed_at TEXT,
      FOREIGN KEY (repository_id) REFERENCES repositories(id)
    );

    CREATE INDEX IF NOT EXISTS idx_review_jobs_repo ON review_jobs(repository_id);
    CREATE INDEX IF NOT EXISTS idx_review_jobs_created ON review_jobs(created_at DESC);

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      repository_id TEXT NOT NULL,
      repository_name TEXT NOT NULL,
      pr_number INTEGER NOT NULL,
      rule_id TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      confidence TEXT NOT NULL,
      classification TEXT NOT NULL,
      cwe TEXT NOT NULL,
      cve TEXT,
      owasp TEXT NOT NULL,
      source_scanner TEXT NOT NULL,
      file_path TEXT NOT NULL,
      start_line INTEGER NOT NULL,
      end_line INTEGER NOT NULL,
      evidence_summary TEXT NOT NULL,
      impact_summary TEXT NOT NULL,
      verification_method TEXT NOT NULL,
      taint_trace_json TEXT NOT NULL DEFAULT '[]',
      vulnerable_snippet TEXT NOT NULL,
      remediated_snippet TEXT NOT NULL,
      remediation_steps TEXT NOT NULL,
      references_json TEXT NOT NULL DEFAULT '[]',
      patched INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (job_id) REFERENCES review_jobs(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_findings_job ON findings(job_id);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

    CREATE TABLE IF NOT EXISTS agent_tasks (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      agent_key TEXT NOT NULL,
      agent_name TEXT NOT NULL,
      responsibility TEXT NOT NULL,
      permissions_json TEXT NOT NULL,
      status TEXT NOT NULL,
      attempt_count INTEGER NOT NULL DEFAULT 1,
      max_retries INTEGER NOT NULL DEFAULT 2,
      timeout_ms INTEGER NOT NULL DEFAULT 15000,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      findings_produced INTEGER NOT NULL DEFAULT 0,
      summary TEXT NOT NULL DEFAULT '',
      error_message TEXT,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      FOREIGN KEY (job_id) REFERENCES review_jobs(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_agent_tasks_job ON agent_tasks(job_id);

    CREATE TABLE IF NOT EXISTS tool_executions (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL,
      agent_key TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      provider TEXT NOT NULL,
      status TEXT NOT NULL,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      input_summary TEXT NOT NULL,
      output_summary TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (job_id) REFERENCES review_jobs(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_tool_exec_job ON tool_executions(job_id);

    CREATE TABLE IF NOT EXISTS risk_decisions (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL UNIQUE,
      outcome TEXT NOT NULL,
      rationale TEXT NOT NULL,
      blocking_findings_count INTEGER NOT NULL DEFAULT 0,
      review_findings_count INTEGER NOT NULL DEFAULT 0,
      prompt_injection_detected INTEGER NOT NULL DEFAULT 0,
      policy_snapshot TEXT NOT NULL,
      recommended_actions_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      FOREIGN KEY (job_id) REFERENCES review_jobs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS approvals (
      id TEXT PRIMARY KEY,
      job_id TEXT,
      repository_name TEXT NOT NULL,
      action_type TEXT NOT NULL,
      title TEXT NOT NULL,
      target_ref TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      action_hash TEXT NOT NULL,
      status TEXT NOT NULL,
      requested_by TEXT NOT NULL,
      decided_by TEXT,
      decision_note TEXT,
      executed_at TEXT,
      execution_result TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);

    CREATE TABLE IF NOT EXISTS security_policies (
      id TEXT PRIMARY KEY,
      rule_key TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      cwe TEXT NOT NULL,
      severity TEXT NOT NULL,
      action TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      require_approval_to_override INTEGER NOT NULL DEFAULT 1,
      repository_scope TEXT NOT NULL DEFAULT 'All repositories',
      description TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_events (
      id TEXT PRIMARY KEY,
      trace_id TEXT,
      actor TEXT NOT NULL,
      event_type TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      outcome TEXT NOT NULL,
      summary TEXT NOT NULL,
      metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);

    CREATE TABLE IF NOT EXISTS system_state (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webhook_deliveries (
      delivery_id TEXT PRIMARY KEY,
      event_type TEXT NOT NULL,
      repository_name TEXT NOT NULL,
      pr_number INTEGER,
      received_at TEXT NOT NULL
    );
  `);
}
