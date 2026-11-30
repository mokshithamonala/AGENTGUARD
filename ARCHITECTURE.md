# AGENTGUARD Architecture

## Modular Monolith Overview

AGENTGUARD runs as a unified Node.js + Express + Vite full-stack server (`server.ts`) bound to `0.0.0.0:3000`, backed by `node:sqlite` (`data/agentguard.db`) with PostgreSQL-compatible normalized relational tables.

### Backend Modules (`server/`)
- `server/db/database.ts`: Parameterized SQLite relational schema (`organisations`, `users`, `sessions`, `repositories`, `review_jobs`, `findings`, `agent_tasks`, `tool_executions`, `risk_decisions`, `approvals`, `security_policies`, `audit_events`, `system_state`, `webhook_deliveries`).
- `server/services/auth.ts`: `crypto.scryptSync` password hashing, `crypto.timingSafeEqual` verification, HMAC-hashed Bearer session tokens, first-run Admin bootstrap, and role-based access control (`admin`, `security_engineer`, `viewer`).
- `server/services/orchestrator.ts`: Central coordinator managing all 15 specialist agents, dependency-aware parallel phases, AbortSignal cancellation, policy risk evaluation (`ALLOW` / `REVIEW` / `BLOCK`), and audit persistence.
- `server/services/scanners.ts`: Deterministic SAST, Secret Detection, Prompt Injection Defense, GitHub Actions Permissions, Cloud/IaC, Static Malware, and dependency extraction engines plus CLI binary availability detection.
- `server/services/geminiAgent.ts`: Server-side `@google/genai` client with structured JSON `responseSchema`, secret redaction, bounded retries, and `<untrusted_repository_data>` prompt isolation.
- `server/services/graphifyMcp.ts`: Allowlisted HTTPS client for `https://api.graphify.com/mcp` with honest local-static fallback.
- `server/services/keenableMcp.ts`: Keenable status adapter + live `https://api.osv.dev/v1/query` vulnerability advisory verification.
- `server/services/approvals.ts`: Human-in-the-loop approval engine binding approvals to SHA-256 hashes of exact action parameters.
- `server/services/killSwitch.ts`: Backend-enforced Kill Switch aborting active jobs, rejecting webhooks/jobs, and blocking privileged writes.
- `server/services/github.ts`: HMAC-SHA256 webhook signature verifier, duplicate delivery guard, and GitHub diff client.

### Frontend Modules (`src/`)
- `LandingPage`: Product overview, live backend preview, and scrypt authentication / first-run Admin setup.
- `CommandCentreView`, `RepoIntelligenceView`, `InvestigationWorkspace`, `VulnerabilityCentreView`, `AgentOperationsView`, `SecurityPolicyView`, `IntegrationsView`, `AuditCentreView`, `SettingsAdminView`.
