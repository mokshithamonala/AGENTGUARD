# AGENTGUARD Specialist Agents

AGENTGUARD coordinates 15 bounded specialist agents under `server/services/orchestrator.ts`:

1. **Repository Intelligence Agent** (`repo_intelligence`) — Queries Graphify MCP or local static analysis for code relationships and blast radius.
2. **Pull Request Agent** (`pull_request`) — Parses PR metadata, changed files, and unified diff hunks.
3. **Vulnerability Research Agent** (`vulnerability_research`) — Runs deterministic SAST checks (SQLi, command injection, path traversal, XSS).
4. **Dependency Intelligence Agent** (`dependency_intelligence`) — Extracts manifest changes and queries OSV.dev / Keenable advisories.
5. **Secret Detection Agent** (`secret_detection`) — Detects cloud keys, GitHub tokens, and fallback signing secrets with automatic redaction.
6. **Prompt Injection Defense Agent** (`prompt_injection_defense`) — Inspects untrusted PR titles, descriptions, comments, and diffs for adversarial instructions.
7. **Malware and Suspicious Behaviour Agent** (`malware_behavior`) — Detects obfuscated base64 evals, curl-pipe-shell hooks, and environment harvesting statically.
8. **Permission Security Agent** (`permission_security`) — Audits GitHub Actions triggers (`pull_request_target`) and `write-all` permissions.
9. **Cloud and Infrastructure Security Agent** (`cloud_infrastructure`) — Reviews Dockerfiles and IaC for root execution, privileged flags, and `0.0.0.0/0` ingress.
10. **API Security Agent** (`api_security`) — Flags unverified `jwt.decode()` authentication paths and SSRF sinks.
11. **Security Intelligence Coordinator** (`security_intel_coordinator`) — Correlates verified scanner evidence with server-side Gemini structured reasoning.
12. **Test and Verification Agent** (`test_verification`) — Deduplicates and distinguishes `Confirmed Finding`, `Scanner-Reported`, and `Model-Suggested` items.
13. **Remediation Agent** (`remediation`) — Produces evidence-backed patch recommendations without modifying branches autonomously.
14. **Risk Decision Agent** (`risk_decision`) — Evaluates verified evidence against active SQLite security policies to produce `ALLOW`, `REVIEW`, or `BLOCK`.
15. **Audit and Monitoring Agent** (`audit_monitoring`) — Persists trace IDs, tool spans, and governance audit records.
