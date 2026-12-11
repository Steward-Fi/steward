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

/**
 * Every secret a real-PostgreSQL fixture handles: the admin URLs, the bare
 * password carried inside each URL (psql receives it decoded as PGPASSWORD),
 * and every generated role password.
 */
export function fixtureSecrets(
  urls: readonly (string | URL | undefined)[],
  passwords: readonly string[],
): string[] {
  const secrets: string[] = [];
  for (const entry of urls) {
    if (!entry) continue;
    const href = typeof entry === "string" ? entry : entry.href;
    secrets.push(href);
    try {
      const password = new URL(href).password;
      if (password) secrets.push(password);
    } catch {
      // Not a parseable URL; the full string is still redacted.
    }
  }
  return [...secrets, ...passwords];
}

/** Redact the complete stream first, then keep only its last `lines` lines. */
export function redactedTail(text: string, knownSecrets: readonly string[], lines = 25): string {
  return redactPgOutput(text, knownSecrets).split("\n").slice(-lines).join("\n");
}

/**
 * Run a statement that embeds a secret (e.g. ALTER ROLE ... PASSWORD). Driver
 * errors may carry the SQL text in enumerable fields such as `query`, so a
 * rejection is replaced by a fixed message with no cause or driver fields.
 */
export async function runSecretStatement(
  label: string,
  run: () => Promise<unknown>,
): Promise<void> {
  let failed = false;
  try {
    await run();
  } catch {
    failed = true;
  }
  if (failed) throw new Error(`${label} failed (statement withheld: contains a secret)`);
}
