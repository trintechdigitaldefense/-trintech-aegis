import { env } from "cloudflare:workers";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";

const APP_ORIGIN = "https://aegis.example.workers.dev";
const TEAM = "example.cloudflareaccess.com";
const AUDIENCE = "test-audience";
const OPERATOR = "operator-a";
const OTHER = "operator-b";
const now = "2026-12-20T00:00:00.000Z";
const uid = () => crypto.randomUUID();

async function authenticatedRequest(path: string, init: RequestInit = {}) {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
  const jwk = await exportJWK(publicKey);
  jwk.kid = "aegis-d1-route-test";
  jwk.alg = "RS256";
  jwk.use = "sig";
  vi.stubGlobal("fetch", vi.fn(async () => new Response(
    JSON.stringify({ keys: [jwk] }),
    { status: 200, headers: { "content-type": "application/json" } },
  )));
  const token = await new SignJWT({ email: "operator@example.com" })
    .setProtectedHeader({ alg: "RS256", kid: "aegis-d1-route-test" })
    .setIssuer(`https://${TEAM}`)
    .setAudience(AUDIENCE)
    .setSubject(OPERATOR)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);
  const headers = new Headers(init.headers);
  headers.set("Cf-Access-Jwt-Assertion", token);
  if (init.method && init.method !== "GET") {
    headers.set("Origin", APP_ORIGIN);
    headers.set("Content-Type", "application/json");
  }
  return worker.fetch(
    new Request(`${APP_ORIGIN}${path}`, { ...init, headers }),
    {
      DB: env.DB,
      ASSETS: { fetch: async () => new Response("dashboard") },
      ACCESS_TEAM_DOMAIN: TEAM,
      ACCESS_AUD: AUDIENCE,
      OPERATOR_EMAIL: "operator@example.com",
      APP_ORIGIN,
    },
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("authenticated Worker routes against local D1", () => {
  it("isolates real HTTP reads and blocks cross-operator mutations", async () => {
    const taskA = uid();
    const taskB = uid();
    const leadA = uid();
    const leadB = uid();
    const approvalB = uid();
    const knowledgeA = uid();
    const knowledgeB = uid();
    const auditA = uid();
    const auditB = uid();

    await env.DB.batch([
      env.DB.prepare("INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, '', 'open', ?, ?)").bind(taskA, OPERATOR, "Operator A task", now, now),
      env.DB.prepare("INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, '', 'open', ?, ?)").bind(taskB, OTHER, "Operator B task", now, now),
      env.DB.prepare("INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, '', 'new', ?, ?)").bind(leadA, OPERATOR, "A organisation", now, now),
      env.DB.prepare("INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, '', 'new', ?, ?)").bind(leadB, OTHER, "B organisation", now, now),
      env.DB.prepare("INSERT INTO approval_requests (id, owner_sub, title, action_summary, risk_note, status, requested_at) VALUES (?, ?, ?, ?, '', 'pending', ?)").bind(approvalB, OTHER, "Other approval", "Synthetic action", now),
      env.DB.prepare("INSERT INTO knowledge_items (id, owner_sub, title, category, body, created_at, updated_at) VALUES (?, ?, ?, 'test', 'private note A', ?, ?)").bind(knowledgeA, OPERATOR, "A note", now, now),
      env.DB.prepare("INSERT INTO knowledge_items (id, owner_sub, title, category, body, created_at, updated_at) VALUES (?, ?, ?, 'test', 'private note B', ?, ?)").bind(knowledgeB, OTHER, "B note", now, now),
      env.DB.prepare("INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) VALUES (?, ?, 'test.a', 'test', ?, ?)").bind(auditA, OPERATOR, "a-object", now),
      env.DB.prepare("INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) VALUES (?, ?, 'test.b', 'test', ?, ?)").bind(auditB, OTHER, "b-object", now),
    ]);

    const cases = [
      ["/api/v1/tasks", "tasks", taskA, taskB],
      ["/api/v1/leads", "leads", leadA, leadB],
      ["/api/v1/approvals", "approvals", null, approvalB],
      ["/api/v1/knowledge", "items", knowledgeA, knowledgeB],
      ["/api/v1/audit", "events", auditA, auditB],
    ] as const;

    for (const [path, key, ownId, otherId] of cases) {
      const response = await authenticatedRequest(path);
      expect(response.status, path).toBe(200);
      const body = await response.json() as Record<string, Array<Record<string, unknown>>>;
      const rows = body[key];
      expect(Array.isArray(rows), path).toBe(true);
      if (ownId) expect(rows.some((row) => row.id === ownId), path).toBe(true);
      expect(rows.some((row) => row.id === otherId), path).toBe(false);
    }

    const detail = await authenticatedRequest(`/api/v1/knowledge/${knowledgeB}`);
    expect(detail.status).toBe(404);

    const patch = await authenticatedRequest(`/api/v1/knowledge/${knowledgeB}`, {
      method: "PATCH",
      body: JSON.stringify({ title: "Hijacked", category: "test", body: "Attempted change" }),
    });
    expect(patch.status).toBe(404);

    const remove = await authenticatedRequest(`/api/v1/knowledge/${knowledgeB}`, { method: "DELETE" });
    expect(remove.status).toBe(404);

    const decision = await authenticatedRequest(`/api/v1/approvals/${approvalB}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision: "approved" }),
    });
    expect(decision.status).toBe(409);

    const untouched = await env.DB.prepare("SELECT status FROM approval_requests WHERE id = ?").bind(approvalB).first<{ status: string }>();
    expect(untouched?.status).toBe("pending");
    const otherNote = await env.DB.prepare("SELECT title, body FROM knowledge_items WHERE id = ?").bind(knowledgeB).first<{ title: string; body: string }>();
    expect(otherNote).toEqual({ title: "B note", body: "private note B" });
  });

  it("returns only the authenticated operator's counts in the real D1 briefing", async () => {
    const expectedTasks = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM tasks WHERE owner_sub = ? AND status = 'open'",
    ).bind(OPERATOR).first<{ total: number }>();
    const expectedLeads = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM leads WHERE owner_sub = ? AND stage = 'new'",
    ).bind(OPERATOR).first<{ total: number }>();
    const response = await authenticatedRequest("/api/v1/briefing");
    expect(response.status).toBe(200);
    const body = await response.json() as { summary: Record<string, number> };
    expect(body.summary).toHaveProperty("open_tasks");
    expect(body.summary).toHaveProperty("new_business_records");
    expect(body.summary).toHaveProperty("pending_approvals");
    expect(body.summary).toHaveProperty("knowledge_notes");
    expect(body.summary.open_tasks).toBe(expectedTasks?.total ?? 0);
    expect(body.summary.new_business_records).toBe(expectedLeads?.total ?? 0);
  });
});
