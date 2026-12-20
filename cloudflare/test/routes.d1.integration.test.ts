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
const routeSigning = generateKeyPair("RS256", { modulusLength: 2048 });

async function authenticatedRequest(path: string, init: RequestInit = {}) {
  const { publicKey, privateKey } = await routeSigning;
  const jwk = await exportJWK(publicKey);
  const routeTestKid = "aegis-d1-route-test";
  jwk.kid = routeTestKid;
  jwk.alg = "RS256";
  jwk.use = "sig";
  vi.stubGlobal("fetch", vi.fn(async () => new Response(
    JSON.stringify({ keys: [jwk] }),
    { status: 200, headers: { "content-type": "application/json" } },
  )));
  const token = await new SignJWT({ email: "operator@example.com" })
    .setProtectedHeader({ alg: "RS256", kid: routeTestKid })
    .setIssuer(`https://${TEAM}`)
    .setAudience(AUDIENCE)
    .setSubject(OPERATOR)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);
  const headers = new Headers(init.headers);
  headers.set("Cf-Access-Jwt-Assertion", token);
  if (init.method && init.method !== "GET") {
    if (!headers.has("Origin")) headers.set("Origin", APP_ORIGIN);
    if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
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
  it("serves the dashboard only after validating the operator Access JWT", async () => {
    const response = await authenticatedRequest("/");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-security-policy")).toContain("default-src 'self'");
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(await response.text()).toBe("dashboard");
  });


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

  it("persists authenticated writes with audit events and enforces input guards", async () => {
    const taskResponse = await authenticatedRequest("/api/v1/tasks", { method: "POST", body: JSON.stringify({ title: "Internal follow-up", description: "Synthetic test task" }) });
    expect(taskResponse.status).toBe(201);
    const task = await taskResponse.json() as { id: string; status: string };
    expect(task.status).toBe("open");
    const taskAudit = await env.DB.prepare("SELECT action FROM audit_events WHERE actor_sub = ? AND object_id = ?").bind(OPERATOR, task.id).first<{ action: string }>();
    expect(taskAudit?.action).toBe("task.created");

    const leadResponse = await authenticatedRequest("/api/v1/leads", { method: "POST", body: JSON.stringify({ organization: "Synthetic Test Company", service_interest: "Internal audit" }) });
    expect(leadResponse.status).toBe(201);
    const lead = await leadResponse.json() as { id: string };
    const leadAudit = await env.DB.prepare("SELECT action FROM audit_events WHERE actor_sub = ? AND object_id = ?").bind(OPERATOR, lead.id).first<{ action: string }>();
    expect(leadAudit?.action).toBe("lead.created");

    const knowledgeResponse = await authenticatedRequest("/api/v1/knowledge", { method: "POST", body: JSON.stringify({ title: "Synthetic procedure", category: "testing", body: "Non-sensitive test content" }) });
    expect(knowledgeResponse.status).toBe(201);
    const note = await knowledgeResponse.json() as { id: string };
    const patchResponse = await authenticatedRequest(`/api/v1/knowledge/${note.id}`, { method: "PATCH", body: JSON.stringify({ title: "Updated synthetic procedure", category: "testing", body: "Updated non-sensitive content" }) });
    expect(patchResponse.status).toBe(200);
    const updated = await env.DB.prepare("SELECT title, body FROM knowledge_items WHERE id = ? AND owner_sub = ?").bind(note.id, OPERATOR).first<{ title: string; body: string }>();
    expect(updated).toEqual({ title: "Updated synthetic procedure", body: "Updated non-sensitive content" });

    const approvalResponse = await authenticatedRequest("/api/v1/approvals", { method: "POST", body: JSON.stringify({ title: "Review synthetic change", action_summary: "Record a test decision only", risk_note: "No external action" }) });
    expect(approvalResponse.status).toBe(201);
    const approval = await approvalResponse.json() as { id: string; status: string };
    expect(approval.status).toBe("pending");
    const decisionResponse = await authenticatedRequest(`/api/v1/approvals/${approval.id}/decision`, { method: "POST", body: JSON.stringify({ decision: "approved" }) });
    expect(decisionResponse.status).toBe(200);
    const decision = await env.DB.prepare("SELECT status, decided_by FROM approval_requests WHERE id = ? AND owner_sub = ?").bind(approval.id, OPERATOR).first<{ status: string; decided_by: string }>();
    expect(decision).toEqual({ status: "approved", decided_by: OPERATOR });
    const approvalAudit = await env.DB.prepare("SELECT action FROM audit_events WHERE actor_sub = ? AND object_id = ? ORDER BY occurred_at").bind(OPERATOR, approval.id).all<{ action: string }>();
    expect(approvalAudit.results.map((row) => row.action).sort()).toEqual(["approval.approved", "approval.requested"]);

    const blocked = await authenticatedRequest("/api/v1/tasks", { method: "POST", body: JSON.stringify({ title: "Contains secret", description: "password=not-a-real-secret-value" }) });
    expect(blocked.status).toBe(422);

    for (const address of ["fc00::1", "fd12:3456::/48", "fe80::1"]) {
      const ipv6Blocked = await authenticatedRequest("/api/v1/tasks", {
        method: "POST",
        body: JSON.stringify({ title: "IPv6 private range", description: `Network ${address}` }),
      });
      expect(ipv6Blocked.status, address).toBe(422);
    }
    const wrongOrigin = await authenticatedRequest("/api/v1/tasks", { method: "POST", headers: { Origin: "https://attacker.example" }, body: JSON.stringify({ title: "Wrong origin", description: "" }) });
    expect(wrongOrigin.status).toBe(403);

    const deleteResponse = await authenticatedRequest(`/api/v1/knowledge/${note.id}`, { method: "DELETE" });
    expect(deleteResponse.status).toBe(200);
    const deleted = await env.DB.prepare("SELECT id FROM knowledge_items WHERE id = ? AND owner_sub = ?").bind(note.id, OPERATOR).first();
    expect(deleted).toBeNull();
    const noteAudit = await env.DB.prepare("SELECT action FROM audit_events WHERE actor_sub = ? AND object_id = ? ORDER BY occurred_at").bind(OPERATOR, note.id).all<{ action: string }>();
    expect(noteAudit.results.map((row) => row.action).sort()).toEqual(["knowledge.created", "knowledge.deleted", "knowledge.updated"]);
  });


  it("rejects malformed, incorrectly typed, oversized and rate-limited requests", async () => {
    const malformed = await authenticatedRequest("/api/v1/tasks", {
      method: "POST",
      body: "{not-json",
    });
    expect(malformed.status).toBe(400);

    const wrongType = await authenticatedRequest("/api/v1/tasks", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ title: "Wrong content type", description: "" }),
    });
    expect(wrongType.status).toBe(400);

    const oversized = await authenticatedRequest("/api/v1/tasks", {
      method: "POST",
      body: JSON.stringify({ title: "Oversized", description: "x".repeat(9000) }),
    });
    expect(oversized.status).toBe(400);

    const previous = await env.DB.prepare(
      "SELECT window_start, request_count FROM rate_limits WHERE actor_sub = ?",
    ).bind(OPERATOR).first<{ window_start: number; request_count: number }>();
    const currentWindow = Math.floor(Date.now() / 60000);
    try {
      await env.DB.prepare(
        "INSERT INTO rate_limits (actor_sub, window_start, request_count) VALUES (?, ?, 60) ON CONFLICT(actor_sub) DO UPDATE SET window_start = excluded.window_start, request_count = 60",
      ).bind(OPERATOR, currentWindow).run();

      const limited = await authenticatedRequest("/api/v1/me");
      expect(limited.status).toBe(429);
      const body = await limited.json() as { error: string };
      expect(body.error).toBe("rate_limit_exceeded");
    } finally {
      if (previous) {
        await env.DB.prepare(
          "UPDATE rate_limits SET window_start = ?, request_count = ? WHERE actor_sub = ?",
        ).bind(previous.window_start, previous.request_count, OPERATOR).run();
      } else {
        await env.DB.prepare("DELETE FROM rate_limits WHERE actor_sub = ?").bind(OPERATOR).run();
      }
    }
  });

});
