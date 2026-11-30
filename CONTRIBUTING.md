# Contributing to AGENTGUARD

1. Fork the repository and create a feature branch from `main`.
2. Install dependencies with `npm install`.
3. Add or update unit/security tests in `tests/agentguard.test.ts` for any scanner rule, governance control, or API route change.
4. Verify locally before opening a pull request:
   - `npm run lint`
   - `npm test`
   - `npm run build`
5. Never commit secrets, `.env` files, or local SQLite database files.
