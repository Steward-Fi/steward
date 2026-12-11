import { describe, expect, test } from "bun:test";
import { redactPgOutput } from "./pg-output-redaction";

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
});
