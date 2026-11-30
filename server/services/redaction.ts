const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'AWS_ACCESS_KEY', regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'GITHUB_TOKEN', regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g },
  { name: 'GOOGLE_API_KEY', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: 'STRIPE_KEY', regex: /\b(sk|rk)_(live|test)_[0-9a-zA-Z]{16,}\b/g },
  { name: 'SLACK_TOKEN', regex: /\bxox[baprs]-[0-9a-zA-Z-]{10,}\b/g },
  {
    name: 'PRIVATE_KEY_BLOCK',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    name: 'BEARER_TOKEN',
    regex: /(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._\-]{16,}/gi,
  },
];

export function redactSecrets(input: string): { redacted: string; count: number } {
  let redacted = input;
  let count = 0;

  for (const { name, regex } of SECRET_PATTERNS) {
    redacted = redacted.replace(regex, (_match, prefix?: string) => {
      count += 1;
      if (name === 'BEARER_TOKEN' && prefix) {
        return `${prefix}[REDACTED:${name}]`;
      }
      return `[REDACTED:${name}]`;
    });
  }

  return { redacted, count };
}

export function maskSecretValue(value: string | undefined): string {
  if (!value) return 'Not configured';
  if (value.length <= 8) return '••••••••';
  return `${value.slice(0, 3)}••••••${value.slice(-3)}`;
}
