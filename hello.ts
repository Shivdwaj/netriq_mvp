import { attachDatabasePool } from "@neon/functions";
import { createRealtime, rawSql } from "@neon/realtime/server";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { Pool } from "pg";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
});
attachDatabasePool(pool);

const jwksUrl = process.env.NEON_AUTH_JWKS_URL;
const jwks = jwksUrl ? createRemoteJWKSet(new URL(jwksUrl)) : null;

const realtime = process.env.NEON_REALTIME_SECRET
  ? createRealtime({
      secret: process.env.NEON_REALTIME_SECRET,
      db: "netriqdb",
    })
  : null;

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function authenticateBearer(request: Request): Promise<{ sub?: string } | null> {
  if (!jwks) return null;
  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  const { payload } = await jwtVerify(token, jwks, {
    issuer: process.env.NEON_AUTH_BASE_URL
      ? new URL(process.env.NEON_AUTH_BASE_URL).origin
      : undefined,
  });
  return { sub: typeof payload.sub === "string" ? payload.sub : undefined };
}

export default async function hello(request: Request): Promise<Response> {
  const url = new URL(request.url);

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    try {
      const result = await pool.query("SELECT 1 AS ok");
      return json({
        ok: result.rows[0]?.ok === 1,
        message: "Hello from Neon Functions",
        service: "neon-functions",
        branch: process.env.NEON_BRANCH || "unknown",
        branchId: process.env.NEON_BRANCH_ID || "unknown",
        postgres: "connected",
        realtimeReady: Boolean(realtime),
      });
    } catch (err) {
      return json(
        {
          ok: false,
          service: "neon-functions",
          postgres: "error",
          detail: err instanceof Error ? err.message : "Database check failed",
        },
        500
      );
    }
  }

  if (request.method === "POST" && url.pathname === "/realtime/seal") {
    try {
      const caller = await authenticateBearer(request);
      if (!caller) {
        return json({ error: "Unauthorized: valid Neon Auth Bearer JWT required." }, 401);
      }
      if (!realtime) {
        return json({ error: "NEON_REALTIME_SECRET not configured." }, 503);
      }
      const body = (await request.json().catch(() => ({}))) as { tenantId?: string };
      const tenantId = typeof body.tenantId === "string" && body.tenantId ? body.tenantId : "default";
      const query = rawSql(
        "SELECT id, tenant_id, title, severity, status, created_at FROM incidents.incidents WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 25",
        [tenantId]
      );
      const sealed = await realtime.seal({ query });
      return json(sealed);
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : "Failed to seal query" },
        401
      );
    }
  }

  return json({ error: "Not found" }, 404);
}
