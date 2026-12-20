import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

const id = () => crypto.randomUUID();

describe("D1 integration and operator isolation", () => {
  it("applies the repository migrations and creates every required table", async () => {
    const result = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?, ?, ?, ?)",
    ).bind("tasks", "leads", "approval_requests", "knowledge_items", "audit_events").all<{ name: string }>();

    expect(result.results.map((row) => row.name).sort()).toEqual([
      "approval_requests",
      "audit_events",
      "knowledge_items",
      "leads",
      "tasks",
    ]);
  });

  it("keeps task and lead reads isolated by operator subject", async () => {
    const taskA = id();
    const taskB = id();
    const leadA = id();
    const leadB = id();
    const now = new Date().toISOString();

    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, '', 'open', ?, ?)",
      ).bind(taskA, "operator-a", "A task", now, now),
      env.DB.prepare(
        "INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, '', 'open', ?, ?)",
      ).bind(taskB, "operator-b", "B task", now, now),
      env.DB.prepare(
        "INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, '', 'new', ?, ?)",
      ).bind(leadA, "operator-a", "A company", now, now),
      env.DB.prepare(
        "INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, '', 'new', ?, ?)",
      ).bind(leadB, "operator-b", "B company", now, now),
    ]);

    const tasks = await env.DB.prepare(
      "SELECT id FROM tasks WHERE owner_sub = ?",
    ).bind("operator-a").all<{ id: string }>();
    const leads = await env.DB.prepare(
      "SELECT id FROM leads WHERE owner_sub = ?",
    ).bind("operator-a").all<{ id: string }>();

    expect(tasks.results.map((row) => row.id)).toEqual([taskA]);
    expect(leads.results.map((row) => row.id)).toEqual([leadA]);
  });

  it("records an approval audit event atomically only for the owning operator", async () => {
    const approvalId = id();
    const now = new Date().toISOString();

    await env.DB.prepare(
      "INSERT INTO approval_requests (id, owner_sub, title, action_summary, risk_note, status, requested_at) VALUES (?, ?, ?, ?, '', 'pending', ?)",
    ).bind(approvalId, "operator-a", "Test approval", "Synthetic test action", now).run();

    const denied = await env.DB.batch([
      env.DB.prepare(
        "UPDATE approval_requests SET status = 'approved', decided_at = ?, decided_by = ? WHERE id = ? AND owner_sub = ? AND status = 'pending'",
      ).bind(now, "operator-b", approvalId, "operator-b"),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) SELECT ?, ?, 'approval.approved', 'approval', ?, ? WHERE changes() > 0",
      ).bind(id(), "operator-b", approvalId, now),
    ]);

    expect(denied[0]?.meta.changes).toBe(0);
    const deniedAudit = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM audit_events WHERE object_id = ?",
    ).bind(approvalId).first<{ total: number }>();
    expect(deniedAudit?.total).toBe(0);

    const approved = await env.DB.batch([
      env.DB.prepare(
        "UPDATE approval_requests SET status = 'approved', decided_at = ?, decided_by = ? WHERE id = ? AND owner_sub = ? AND status = 'pending'",
      ).bind(now, "operator-a", approvalId, "operator-a"),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) SELECT ?, ?, 'approval.approved', 'approval', ?, ? WHERE changes() > 0",
      ).bind(id(), "operator-a", approvalId, now),
    ]);

    expect(approved[0]?.meta.changes).toBe(1);
    const approval = await env.DB.prepare(
      "SELECT status, decided_by FROM approval_requests WHERE id = ?",
    ).bind(approvalId).first<{ status: string; decided_by: string }>();
    expect(approval).toEqual({ status: "approved", decided_by: "operator-a" });

    const audit = await env.DB.prepare(
      "SELECT actor_sub, action FROM audit_events WHERE object_id = ?",
    ).bind(approvalId).all<{ actor_sub: string; action: string }>();
    expect(audit.results).toEqual([{ actor_sub: "operator-a", action: "approval.approved" }]);

    const repeated = await env.DB.batch([
      env.DB.prepare(
        "UPDATE approval_requests SET status = 'rejected', decided_at = ?, decided_by = ? WHERE id = ? AND owner_sub = ? AND status = 'pending'",
      ).bind(now, "operator-a", approvalId, "operator-a"),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) SELECT ?, ?, 'approval.rejected', 'approval', ?, ? WHERE changes() > 0",
      ).bind(id(), "operator-a", approvalId, now),
    ]);
    expect(repeated[0]?.meta.changes).toBe(0);
    const finalAudit = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM audit_events WHERE object_id = ?",
    ).bind(approvalId).first<{ total: number }>();
    expect(finalAudit?.total).toBe(1);
  });

  it("enforces schema constraints in the D1 SQLite engine", async () => {
    await expect(
      env.DB.prepare(
        "INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, '', 'unexpected', ?, ?)",
      ).bind(id(), "operator-a", "Invalid status", new Date().toISOString(), new Date().toISOString()).run(),
    ).rejects.toThrow();
  });
});
