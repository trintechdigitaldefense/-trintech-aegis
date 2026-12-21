import { createRemoteJWKSet, jwtVerify } from "jose";

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  ACCESS_TEAM_DOMAIN: string;
  ACCESS_AUD: string;
  OPERATOR_EMAIL: string;
  APP_ORIGIN: string;
}

interface AccessClaims {
  sub?: string;
  email?: string;
  email_verified?: boolean;
}

interface Operator {
  sub: string;
  email: string;
}

// Reuse jose's remote JWKS cache across requests within a Worker isolate.
const jwksByIssuer = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    },
  });

function requiredConfig(env: Env): boolean {
  return Boolean(
    env.DB &&
    env.ACCESS_TEAM_DOMAIN &&
    env.ACCESS_AUD &&
    env.OPERATOR_EMAIL &&
    env.APP_ORIGIN,
  );
}

async function authenticate(request: Request, env: Env): Promise<Operator | null> {
  if (!requiredConfig(env)) return null;

  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) return null;

  try {
    const teamDomain = env.ACCESS_TEAM_DOMAIN.trim().toLowerCase();
    if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(teamDomain)) return null;
    const issuer = `https://${teamDomain}`;
    let jwks = jwksByIssuer.get(issuer);
    if (!jwks) {
      jwks = createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`));
      jwksByIssuer.set(issuer, jwks);
    }
    const verified = await jwtVerify(token, jwks, {
      issuer,
      audience: env.ACCESS_AUD,
      algorithms: ["RS256"],
    });
    const claims = verified.payload as AccessClaims;
    const email = claims.email?.trim().toLowerCase();
    const allowedEmail = env.OPERATOR_EMAIL.trim().toLowerCase();

    if (
      !claims.sub ||
      !email ||
      email !== allowedEmail
    ) {
      return null;
    }

    return { sub: claims.sub, email };
  } catch {
    return null;
  }
}

function containsSensitiveMaterial(value: string): boolean {
  return (
    /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(value) ||
    /\b(?:\+?\d[\d ()-]{7,}\d)\b/.test(value) ||
    /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/.test(value) ||
    /(?:^|[^0-9a-f])(?:(?:fc|fd)[0-9a-f]{2}|fe[89ab][0-9a-f])(?::[0-9a-f]{0,4}){1,7}(?:\/\d{1,3})?(?=$|[^0-9a-f])/i.test(value) ||
    /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']?[^ "'\n]{6,}/i.test(value) ||
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(value)
  );
}

function validMutationOrigin(request: Request, env: Env): boolean {
  return request.headers.get("Origin") === env.APP_ORIGIN;
}

async function readJson(request: Request, maximumBytes: number): Promise<Record<string, unknown> | null> {
  const contentType = request.headers.get("Content-Type")?.toLowerCase() ?? "";
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) return null;

  const declaredLength = Number(request.headers.get("Content-Length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > maximumBytes) return null;

  const reader = request.body?.getReader();
  if (!reader) return null;

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    return value as Record<string, unknown>;
  } catch {
    return null;
  }
}

async function handleApi(request: Request, env: Env): Promise<Response> {
  if (!requiredConfig(env)) return json({ error: "service_not_configured" }, 503);

  const operator = await authenticate(request, env);
  if (!operator) return json({ error: "unauthorized" }, 401);

  const minuteWindow = Math.floor(Date.now() / 60000);
  await env.DB.prepare(
    "INSERT INTO rate_limits (actor_sub, window_start, request_count) VALUES (?, ?, 1) ON CONFLICT(actor_sub) DO UPDATE SET request_count = CASE WHEN window_start < ? THEN 1 ELSE request_count + 1 END, window_start = CASE WHEN window_start < ? THEN excluded.window_start ELSE window_start END",
  ).bind(operator.sub, minuteWindow, minuteWindow, minuteWindow).run();
  const rate = await env.DB.prepare(
    "SELECT request_count FROM rate_limits WHERE actor_sub = ?",
  ).bind(operator.sub).first<{ request_count: number }>();
  if ((rate?.request_count ?? 0) > 60) {
    return json({ error: "rate_limit_exceeded" }, 429);
  }

  const url = new URL(request.url);
  if (url.pathname === "/api/v1/me" && request.method === "GET") {
    return json({ email: operator.email, role: "operator" });
  }

  if (url.pathname === "/api/v1/audit" && request.method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, action, object_type, object_id, occurred_at FROM audit_events WHERE actor_sub = ? ORDER BY occurred_at DESC LIMIT 100",
    ).bind(operator.sub).all();
    return json({ events: result.results ?? [] });
  }

  if (url.pathname === "/api/v1/briefing" && request.method === "GET") {
    const [tasks, leads, approvals, knowledge] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS total FROM tasks WHERE owner_sub = ? AND status = 'open'").bind(operator.sub).first<{ total: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM leads WHERE owner_sub = ? AND stage = 'new'").bind(operator.sub).first<{ total: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM approval_requests WHERE owner_sub = ? AND status = 'pending'").bind(operator.sub).first<{ total: number }>(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM knowledge_items WHERE owner_sub = ?").bind(operator.sub).first<{ total: number }>(),
    ]);
    return json({
      generated_at: new Date().toISOString(),
      summary: {
        open_tasks: tasks?.total ?? 0,
        new_business_records: leads?.total ?? 0,
        pending_approvals: approvals?.total ?? 0,
        knowledge_notes: knowledge?.total ?? 0,
      },
      guidance: [
        "Review pending approvals before undertaking gated actions.",
        "Prioritise open internal tasks and verify their current status.",
        "Keep client-sensitive information out of this workspace until database encryption and production acceptance are complete.",
      ],
    });
  }

  if (url.pathname === "/api/v1/tasks" && request.method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, title, description, status, created_at, updated_at FROM tasks WHERE owner_sub = ? ORDER BY updated_at DESC LIMIT 100",
    )
      .bind(operator.sub)
      .all();
    return json({ tasks: result.results ?? [] });
  }

  if (url.pathname === "/api/v1/tasks" && request.method === "POST") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const body = await readJson(request, 8192);
    if (!body) return json({ error: "invalid_or_oversized_json" }, 400);

    const title = typeof body.title === "string" ? body.title.trim() : "";
    const description = typeof body.description === "string" ? body.description.trim() : "";
    if (!title || title.length > 120 || description.length > 2000) {
      return json({ error: "invalid_task_fields" }, 422);
    }
    if (containsSensitiveMaterial(title + "\n" + description)) return json({ error: "sensitive_material_blocked" }, 422);

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO tasks (id, owner_sub, title, description, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'open', ?, ?)",
      ).bind(id, operator.sub, title, description, now, now),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) VALUES (?, ?, 'task.created', 'task', ?, ?)",
      ).bind(crypto.randomUUID(), operator.sub, id, now),
    ]);
    return json({ id, title, description, status: "open", created_at: now, updated_at: now }, 201);
  }

  if (url.pathname === "/api/v1/leads" && request.method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, organization, service_interest, stage, created_at, updated_at FROM leads WHERE owner_sub = ? ORDER BY updated_at DESC LIMIT 100",
    )
      .bind(operator.sub)
      .all();
    return json({ leads: result.results ?? [] });
  }

  if (url.pathname === "/api/v1/leads" && request.method === "POST") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const body = await readJson(request, 8192);
    if (!body) return json({ error: "invalid_or_oversized_json" }, 400);

    const organization = typeof body.organization === "string" ? body.organization.trim() : "";
    const serviceInterest = typeof body.service_interest === "string" ? body.service_interest.trim() : "";
    if (!organization || organization.length > 120 || serviceInterest.length > 120) {
      return json({ error: "invalid_lead_fields" }, 422);
    }
    if (containsSensitiveMaterial(organization + "\n" + serviceInterest)) return json({ error: "sensitive_material_blocked" }, 422);

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO leads (id, owner_sub, organization, service_interest, stage, created_at, updated_at) VALUES (?, ?, ?, ?, 'new', ?, ?)",
      ).bind(id, operator.sub, organization, serviceInterest, now, now),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) VALUES (?, ?, 'lead.created', 'lead', ?, ?)",
      ).bind(crypto.randomUUID(), operator.sub, id, now),
    ]);
    return json({ id, organization, service_interest: serviceInterest, stage: "new", created_at: now, updated_at: now }, 201);
  }

  if (url.pathname === "/api/v1/knowledge" && request.method === "GET") {
    const query = (url.searchParams.get("q") ?? "").trim().slice(0, 120);
    const pattern = `%${query}%`;
    const result = await env.DB.prepare(
      query
        ? "SELECT id, title, category, substr(body, 1, 500) AS preview, created_at, updated_at FROM knowledge_items WHERE owner_sub = ? AND (title LIKE ? OR category LIKE ? OR body LIKE ?) ORDER BY updated_at DESC LIMIT 100"
        : "SELECT id, title, category, substr(body, 1, 500) AS preview, created_at, updated_at FROM knowledge_items WHERE owner_sub = ? ORDER BY updated_at DESC LIMIT 100",
    ).bind(...(query ? [operator.sub, pattern, pattern, pattern] : [operator.sub])).all();
    return json({ items: result.results ?? [] });
  }

  const knowledgeMatch = url.pathname.match(/^\/api\/v1\/knowledge\/([0-9a-f-]{36})$/i);
  if (knowledgeMatch && request.method === "GET") {
    const item = await env.DB.prepare(
      "SELECT id, title, category, body, created_at, updated_at FROM knowledge_items WHERE id = ? AND owner_sub = ?",
    ).bind(knowledgeMatch[1], operator.sub).first();
    if (!item) return json({ error: "knowledge_item_not_found" }, 404);
    return json({ item });
  }

  if (url.pathname === "/api/v1/knowledge" && request.method === "POST") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const body = await readJson(request, 16000);
    if (!body) return json({ error: "invalid_or_oversized_json" }, 400);
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const category = typeof body.category === "string" ? body.category.trim() : "general";
    const content = typeof body.body === "string" ? body.body.trim() : "";
    if (!title || title.length > 160 || category.length > 80 || !content || content.length > 12000) {
      return json({ error: "invalid_knowledge_fields" }, 422);
    }
    if (containsSensitiveMaterial(title + "\n" + category + "\n" + content)) return json({ error: "sensitive_material_blocked" }, 422);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO knowledge_items (id, owner_sub, title, category, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      ).bind(id, operator.sub, title, category || "general", content, now, now),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) VALUES (?, ?, 'knowledge.created', 'knowledge_item', ?, ?)",
      ).bind(crypto.randomUUID(), operator.sub, id, now),
    ]);
    return json({ id, title, category: category || "general", created_at: now, updated_at: now }, 201);
  }

  const knowledgeItemMatch = url.pathname.match(/^\/api\/v1\/knowledge\/([0-9a-f-]{36})$/i);
  if (knowledgeItemMatch && request.method === "PATCH") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const body = await readJson(request, 16000);
    if (!body) return json({ error: "invalid_or_oversized_json" }, 400);
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const category = typeof body.category === "string" ? body.category.trim() : "general";
    const content = typeof body.body === "string" ? body.body.trim() : "";
    if (!title || title.length > 160 || category.length > 80 || !content || content.length > 12000) {
      return json({ error: "invalid_knowledge_fields" }, 422);
    }
    if (containsSensitiveMaterial(title + "\n" + category + "\n" + content)) return json({ error: "sensitive_material_blocked" }, 422);
    const id = knowledgeItemMatch[1];
    const now = new Date().toISOString();
    const results = await env.DB.batch([
      env.DB.prepare(
        "UPDATE knowledge_items SET title = ?, category = ?, body = ?, updated_at = ? WHERE id = ? AND owner_sub = ?",
      ).bind(title, category || "general", content, now, id, operator.sub),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) SELECT ?, ?, 'knowledge.updated', 'knowledge_item', ?, ? WHERE changes() > 0",
      ).bind(crypto.randomUUID(), operator.sub, id, now),
    ]);
    if (!results[0]?.meta.changes) return json({ error: "knowledge_item_not_found" }, 404);
    return json({ id, title, category: category || "general", updated_at: now });
  }

  if (knowledgeItemMatch && request.method === "DELETE") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const id = knowledgeItemMatch[1];
    const now = new Date().toISOString();
    const results = await env.DB.batch([
      env.DB.prepare(
        "DELETE FROM knowledge_items WHERE id = ? AND owner_sub = ?",
      ).bind(id, operator.sub),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) SELECT ?, ?, 'knowledge.deleted', 'knowledge_item', ?, ? WHERE changes() > 0",
      ).bind(crypto.randomUUID(), operator.sub, id, now),
    ]);
    if (!results[0]?.meta.changes) return json({ error: "knowledge_item_not_found" }, 404);
    return json({ id, deleted: true });
  }

  if (url.pathname === "/api/v1/approvals" && request.method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, title, action_summary, risk_note, status, requested_at, decided_at, decided_by FROM approval_requests WHERE owner_sub = ? ORDER BY requested_at DESC LIMIT 100",
    ).bind(operator.sub).all();
    return json({ approvals: result.results ?? [] });
  }

  if (url.pathname === "/api/v1/approvals" && request.method === "POST") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const body = await readJson(request, 8192);
    if (!body) return json({ error: "invalid_or_oversized_json" }, 400);
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const actionSummary = typeof body.action_summary === "string" ? body.action_summary.trim() : "";
    const riskNote = typeof body.risk_note === "string" ? body.risk_note.trim() : "";
    if (!title || title.length > 120 || !actionSummary || actionSummary.length > 1000 || riskNote.length > 1000) {
      return json({ error: "invalid_approval_fields" }, 422);
    }
    if (containsSensitiveMaterial(title + "\n" + actionSummary + "\n" + riskNote)) return json({ error: "sensitive_material_blocked" }, 422);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO approval_requests (id, owner_sub, title, action_summary, risk_note, status, requested_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
      ).bind(id, operator.sub, title, actionSummary, riskNote, now),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) VALUES (?, ?, 'approval.requested', 'approval', ?, ?)",
      ).bind(crypto.randomUUID(), operator.sub, id, now),
    ]);
    return json({ id, title, action_summary: actionSummary, risk_note: riskNote, status: "pending", requested_at: now }, 201);
  }

  const approvalMatch = url.pathname.match(/^\/api\/v1\/approvals\/([0-9a-f-]{36})\/decision$/i);
  if (approvalMatch && request.method === "POST") {
    if (!validMutationOrigin(request, env)) return json({ error: "invalid_origin" }, 403);
    const body = await readJson(request, 8192);
    if (!body || (body.decision !== "approved" && body.decision !== "rejected")) {
      return json({ error: "invalid_decision" }, 422);
    }
    const id = approvalMatch[1];
    const now = new Date().toISOString();
    const results = await env.DB.batch([
      env.DB.prepare(
        "UPDATE approval_requests SET status = ?, decided_at = ?, decided_by = ? WHERE id = ? AND owner_sub = ? AND status = 'pending'",
      ).bind(body.decision, now, operator.sub, id, operator.sub),
      env.DB.prepare(
        "INSERT INTO audit_events (id, actor_sub, action, object_type, object_id, occurred_at) SELECT ?, ?, ?, 'approval', ?, ? WHERE changes() > 0",
      ).bind(crypto.randomUUID(), operator.sub, `approval.${body.decision}`, id, now),
    ]);
    if (!results[0]?.meta.changes) return json({ error: "approval_not_pending_or_not_found" }, 409);
    return json({ id, status: body.decision, decided_at: now });
  }

  return json({ error: "not_found" }, 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/healthz" && request.method === "GET") {
      return json({ status: "ok", service: "trintech-aegis-cloud" });
    }
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env);
      } catch {
        return json({ error: "internal_error" }, 500);
      }
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return json({ error: "method_not_allowed" }, 405);
    }
    // The dashboard is private too. API authentication alone would still expose
    // the application shell and its operational metadata to unauthenticated visitors.
    if (!requiredConfig(env)) return json({ error: "service_not_configured" }, 503);
    const operator = await authenticate(request, env);
    if (!operator) return json({ error: "unauthorized" }, 401);
    const asset = await env.ASSETS.fetch(request);
    const headers = new Headers(asset.headers);
    headers.set("content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    headers.set("x-content-type-options", "nosniff");
    headers.set("x-frame-options", "DENY");
    headers.set("referrer-policy", "no-referrer");
    headers.set("permissions-policy", "camera=(), microphone=(), geolocation=()");
    headers.set("cache-control", "no-store");
    return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers });
  },
};
