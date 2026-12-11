/**
 * Redact subprocess output from real-PostgreSQL fixtures before it reaches a
 * test failure. Known secrets are removed by exact value first (raw, URI
 * encoded and URI decoded forms); the pattern pass is only a backstop.
 */
export function redactPgOutput(text: string, knownSecrets: readonly string[] = []): string {
  const forms = new Set<string>();
  for (const secret of knownSecrets) {
    if (!secret) continue;
    forms.add(secret);
    forms.add(encodeURIComponent(secret));
    try {
      forms.add(decodeURIComponent(secret));
    } catch {
      // Not valid URI encoding; the raw and encoded forms still apply.
    }
  }
  let output = text;
  // Longest first so a connection string is removed before its password.
  for (const form of [...forms].filter(Boolean).sort((a, b) => b.length - a.length)) {
    output = output.split(form).join("[redacted]");
  }
  return (
    output
      // Userinfo of any URL: greedy to the last "@" before the host.
      .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/]*@/gi, "$1[redacted]@")
      // JSON or quoted key/value password fields.
      .replace(/(["']?password["']?\s*[:=]\s*)(["'])(?:\\.|(?!\2).)*\2/gi, "$1$2[redacted]$2")
      // Unquoted password=, PGPASSWORD= and password: forms.
      .replace(/((?:pg)?password\s*[:=]\s*)(?!["'[])\S+/gi, "$1[redacted]")
  );
}
