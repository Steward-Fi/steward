import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createDb, createPostgresClient, withRequestDatabase } from "@stwd/db";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { Hono } from "hono";
import { invalidateTenantCorsCache, tenantCors } from "../middleware/tenant-cors";
import { identityDiscoveryRoutes } from "../routes/discovery";
import { isolatedRlsDatabase } from "./isolated-rls-database";

const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Discovery and CORS proof requires a real PostgreSQL DATABASE_URL");
}
const isolated = isolatedRlsDatabase(source, "discovery_cors");
const { login, roles, options, isolatedUrl } = isolated;
const inspector = createPostgresClient(isolatedUrl.href, options);
// A single backend makes a leaked session setting visible on the next checkout.
const { client, db } = createDb(login(roles.app), options);
const app = new Hono();
app.use("*", tenantCors);
app.route("/", identityDiscoveryRoutes);
app.get("/resource", (c) => c.text("ok"));
const alpha = "https://alpha.example";
const beta = "https://beta.example";
const disabled = "https://disabled.example";

async function assertUnbound() {
  const [row] = await client`select nullif(current_setting('steward.tenant_id',true),'') as tenant,
    nullif(current_setting('steward.user_id',true),'') as principal,
    exists(select from tenants) or exists(select from tenant_configs) or exists(select from tenant_app_clients) as visible`;
  expect(row).toEqual({ tenant: null, principal: null, visible: false });
}
async function request(path: string, init?: RequestInit) {
  const response = await withRuntimeEnvironment(
    {
      NODE_ENV: "production",
      STEWARD_APP_DATABASE_ROLE: roles.app,
      STEWARD_PLATFORM_DATABASE_URL: login(roles.platform),
      STEWARD_PLATFORM_DATABASE_ROLE: roles.platform,
    },
    () => withRequestDatabase(db, async () => app.request(`https://api.example${path}`, init)),
  );
  await assertUnbound();
  return response;
}
async function cors(origin: string, allowed: boolean, tenant?: string) {
  for (const method of ["OPTIONS", "GET"]) {
    const headers = new Headers({ Origin: origin });
    if (tenant) headers.set("X-Steward-Tenant", tenant);
    if (method === "OPTIONS") headers.set("Access-Control-Request-Method", "GET");
    const response = await request("/resource", { method, headers });
    expect(response.status).toBe(method === "GET" ? 200 : allowed ? 204 : 403);
    expect(response.headers.get("access-control-allow-origin")).toBe(allowed ? origin : null);
  }
}

describe("pre-auth discovery and CORS under FORCE RLS", () => {
  beforeAll(async () => {
    await isolated.activate();
    const [identity] = await client`select current_user as role, session_user as login,
      bool_or(r.rolsuper or r.rolbypassrls or r.oid=c.relowner) as privileged,
      count(*) filter(where c.relrowsecurity and c.relforcerowsecurity)::int as forced,
      has_function_privilege('steward_bootstrap.tenant_ids_for_internal_job()', 'EXECUTE') as inventory
      from pg_roles r, pg_class c where r.rolname=current_user and c.oid in
      ('public.tenants'::regclass,'public.tenant_configs'::regclass,'public.tenant_app_clients'::regclass)`;
    expect(identity).toEqual({
      role: roles.app,
      login: roles.app,
      privileged: false,
      forced: 3,
      inventory: false,
    });
    await inspector`insert into tenants(id,name,api_key_hash) values ('alpha','Alpha','alpha'),('beta','Beta','beta'),('retired','Retired','retired')`;
    await inspector`insert into tenant_configs(tenant_id,allowed_origins) values ('alpha',array[${alpha}]::text[])`;
    await inspector`insert into tenant_app_clients(tenant_id,id,name,enabled,allowed_origins) values
      ('beta','web','Web',true,array[${beta}]::text[]),('alpha','old','Old',false,array[${disabled}]::text[])`;
    await assertUnbound();
  }, 120_000);
  afterAll(async () => {
    await isolated.dispose(() =>
      Promise.all([client, inspector].map((c) => c.end({ timeout: 2 }))),
    );
  }, 30_000);
  test("both discovery documents distinguish present, unknown and removed tenants", async () => {
    // Tenants have no active flag. Removal ends discovery eligibility.
    await inspector`delete from tenants where id='retired'`;
    for (const document of ["jwks.json", "openid-configuration"]) {
      for (const id of ["alpha", "beta", "unknown", "retired"]) {
        const response = await request(`/tenants/${id}/.well-known/${document}`);
        expect(response.status).toBe(id === "alpha" || id === "beta" ? 200 : 404);
      }
    }
  });
  test("headerless requests use the union of config and enabled client origins", async () => {
    await cors(alpha, true);
    await cors(beta, true);
    await cors(disabled, false);
    await cors("https://unknown.example", false);
  });
  test("tenant hints restrict the union even on a reused app connection", async () => {
    await cors(alpha, true, "alpha");
    await cors(beta, true, "beta");
    await cors(beta, false, "alpha");
    await cors(alpha, false, "beta");
    await cors(alpha, false, "unknown");
  });
  test("invalidation refreshes both views without changing the other tenant", async () => {
    const fresh = "https://new.example";
    await cors(alpha, true, "alpha");
    await cors(alpha, true);
    await inspector`update tenant_configs set allowed_origins=array[${fresh}]::text[] where tenant_id='alpha'`;
    invalidateTenantCorsCache("alpha");
    await cors(alpha, false);
    await cors(alpha, false, "alpha");
    await cors(fresh, true);
    await cors(fresh, true, "alpha");
    await cors(fresh, false, "beta");
    await cors(beta, true, "beta");
  });
});
