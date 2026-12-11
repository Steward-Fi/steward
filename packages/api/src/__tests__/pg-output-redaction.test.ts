import { describe, expect, test } from "bun:test";
import {
  fixtureSecrets,
  redactedTail,
  redactPgOutput,
  runSecretStatement,
} from "./pg-output-redaction";

const SECRET_MARKERS = ["s3cr", "demo", "x9!", "p%40ss", "p@ss", "hunter"];
function expectClean(output: string) {
  for (const marker of SECRET_MARKERS) expect(output).not.toContain(marker);
}

describe("real-PG fixture output redaction", () => {
  test("removes a quoted password in a psql error", () => {
    const out = redactPgOutput(`ERROR: alter role app password 's3cr x9!' failed`, ["s3cr x9!"]);
    expectClean(out);
    expect(out).toContain("[redacted]");
  });

  test("removes an apostrophe inside a URL password, with or without the known value", () => {
    const url = "postgresql://fixture:demo'example@localhost/db";
    expectClean(redactPgOutput(`connect ${url} failed`, [url]));
    const backstop = redactPgOutput(`connect ${url} failed`);
    expectClean(backstop);
    expect(backstop).toContain("postgresql://[redacted]@localhost/db");
  });

  test("removes percent-encoded and decoded forms of a known password", () => {
    const password = "p@ss/hunter";
    const encoded = `postgres://app:${encodeURIComponent(password)}@db:5432/x`;
    const out = redactPgOutput(`url=${encoded} raw=${password}`, [password]);
    expectClean(out);
  });

  test("removes JSON and env password fields", () => {
    const out = redactPgOutput(
      `{"password": "hunter2", "user": "app"} PGPASSWORD=demo123 password=s3cr`,
    );
    expectClean(out);
    expect(out).toContain('"user": "app"');
  });

  test("fixture secrets include the bare admin password psql receives as PGPASSWORD", () => {
    const admin = "postgres://admin:first%20second@localhost:5432/steward_x";
    const secrets = fixtureSecrets([admin, new URL(admin)], ["rolepw"]);
    const out = redactPgOutput("PGPASSWORD=first second psql: fatal; role pw rolepw", secrets);
    expect(out).not.toContain("first");
    expect(out).not.toContain("second");
    expect(out).not.toContain("rolepw");
  });

  test("redacts the full stream before tailing so a secret cannot straddle the cutoff", () => {
    const secret = "line-one-secret\nline-two-secret";
    const filler = Array.from({ length: 30 }, (_, i) => `noise ${i}`).join("\n");
    const text = `${filler}\nprefix ${secret} suffix`;
    const out = redactedTail(text, [secret], 1);
    expect(out).not.toContain("line-two-secret");
    expect(out).toContain("suffix");
    const naive = redactPgOutput(text.split("\n").slice(-1).join("\n"), [secret]);
    expect(naive).toContain("line-two-secret");
  });

  test("secret-bearing statements fail without exposing the driver error or its query", async () => {
    const sentinel = "sentinel-role-pw-7Q";
    const driverError = Object.assign(new Error(`role rejected: ${sentinel}`), {
      query: `alter role app password '${sentinel}'`,
      parameters: [sentinel],
    });
    let caught: unknown;
    try {
      await runSecretStatement("alter role app password", async () => {
        throw driverError;
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(Error);
    const err = caught as Error & Record<string, unknown>;
    expect(err.cause).toBeUndefined();
    expect(err.query).toBeUndefined();
    const rendered = `${err.message}\n${err.stack ?? ""}\n${JSON.stringify(err)}\n${Bun.inspect(err)}`;
    expect(rendered).not.toContain(sentinel);
    expect(err.message).toContain("statement withheld");
  });

  test("secret-bearing statements pass through on success", async () => {
    let ran = false;
    await runSecretStatement("ok", async () => {
      ran = true;
    });
    expect(ran).toBe(true);
  });
});
