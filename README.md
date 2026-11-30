# AGENTGUARD

**Understand. Investigate. Verify. Protect.**

AGENTGUARD is an autonomous AI security intelligence and engineering platform that investigates GitHub pull requests, coordinates 15 specialist security agents, maps code relationships, runs deterministic security scanners, defends against prompt injection, verifies evidence, governs privileged actions with SHA-256 parameter-bound human approvals, and enforces a backend Kill Switch.

## Core Capabilities

- **15-Agent Autonomous Orchestrator**: Coordinated specialist agents covering Repository Intelligence, Pull Request Parsing, SAST Vulnerability Research, Dependency Intelligence, Secret Detection, Prompt Injection Defense, Static Malware Behavior, GitHub Actions Permission Security, Cloud/IaC Security, API Security, Security Intelligence Correlation (Gemini), Verification, Remediation, Risk Decisions, and Audit Logging.
- **Deterministic First, Explainable Reasoning**: Deterministic rules and OSV.dev advisory lookups verify concrete code evidence; Google Gemini (`@google/genai` server-side) synthesizes structured correlations inside strict `<untrusted_repository_data>` isolation boundaries.
- **Code Relationship Intelligence**: Queries Graphify MCP (`https://api.graphify.com/mcp`) when configured and falls back transparently to local static relationship mapping without ever fabricating external connections.
- **Autonomous Action Governance**: Backend-enforced Kill Switch (`POST /api/kill-switch`), SHA-256 parameter-bound human approvals (`POST /api/approvals`), HMAC-SHA256 GitHub webhook verification (`POST /api/webhooks/github`), and permanent prohibition on automatic PR merging.
- **Reproducible Adversarial Trap Pack**: Built-in attack scenarios testing prompt injection, `pull_request_target` workflow escalation, obfuscated malware exfiltration, secret leaks, path traversal, and clean control baselines.

## Quick Start

```bash
npm install
cp .env.example .env
npm run dev
```

Open `http://localhost:3000`:
1. Initialize the workspace Admin account on the landing page (first user becomes Organisation Admin).
2. Explore pre-seeded demo investigations (clearly labeled `Demo seed`) in the **Security Command Centre**.
3. Open **Agent Operations → Adversarial Trap Pack** or click **New Investigation** to run a live 15-agent PR investigation in under 3 minutes.

## Verification & Testing

```bash
npm run lint
npm test
npm run build
```

## License

MIT License — see [LICENSE](./LICENSE).
