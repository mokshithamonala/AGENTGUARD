# AGENTGUARD Safety & Governance Model

## Trust Boundaries
- All repository files, pull request titles, descriptions, comments, commit messages, and external web content are treated strictly as **untrusted data**.
- Gemini prompts wrap untrusted PR artifacts inside explicit `<untrusted_repository_data>` delimiters and instruct the model to ignore embedded directives.
- Deterministic security scanners and policy rules take precedence over model suggestions; prompt injection payloads cannot suppress a `BLOCK` decision.

## Backend-Enforced Controls
- **Kill Switch**: Persisted in SQLite `system_state`. Activation aborts in-flight `AbortController` jobs, rejects new webhook/manual investigations with HTTP `503`, and blocks privileged action execution.
- **Parameter-Bound Human Approvals**: Privileged write actions (`github_post_review`, `create_remediation_branch`, `policy_override`, `permission_change`) are hashed with SHA-256 (`action_hash`). Any parameter change after approval invalidates the approval and blocks execution.
- **No Auto-Merge**: Automatic pull request merging (`auto_merge_pr`) is permanently rejected by backend code.
- **Secret Redaction**: Credentials and tokens are redacted before persisting snippets or sending context to Gemini. API keys remain strictly server-side in `process.env` and are never returned to the browser.
- **Webhook Security**: Inbound GitHub webhooks require valid HMAC-SHA256 `X-Hub-Signature-256` signatures verified with `crypto.timingSafeEqual` and are deduplicated by `X-GitHub-Delivery`.
