import { expect, test } from "bun:test";

test("both HTTPS servers explicitly require intermediate TLS", async () => {
  const config = await Bun.file(new URL("./nginx.conf", import.meta.url)).text();
  const servers = config.split(/^server \{/m).filter((s) => s.includes("listen 443"));
  expect(servers).toHaveLength(2);
  for (const server of servers) {
    expect(server).toMatch(/^ {4}ssl_protocols TLSv1\.2 TLSv1\.3;$/m);
    expect(server).toMatch(/^ {4}ssl_prefer_server_ciphers off;$/m);
    expect(server).toMatch(/^ {4}ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:[^;]+;$/m);
  }
});
