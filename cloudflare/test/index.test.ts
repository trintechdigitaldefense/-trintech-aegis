import { describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const database = (queries: Array<{ sql: string; values: unknown[] }> = []) => ({
  prepare: (query: string) => ({
    bind: (...values: unknown[]) => {
      queries.push({ sql: query, values });
      return {
      run: async () => ({ success: true }),
      first: async () => query.includes("SELECT request_count")
        ? { request_count: 1 }
        : null,
      all: async () => ({ results: [] }),
      };
    },
  }),
  batch: async () => [],
});

const env = (overrides: Record<string, unknown> = {}) =>
  ({
    DB: database(),
    ASSETS: { fetch: vi.fn(async () => new Response("dashboard")) },
    ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com",
    ACCESS_AUD: "test-audience",
    OPERATOR_EMAIL: "operator@example.com",
    APP_ORIGIN: "https://aegis.example.workers.dev",
    ...overrides,
  }) as never;

describe("AEGIS Cloud Worker security boundaries", () => {
  it("serves a minimal liveness response with defensive headers", async () => {
    const response = await worker.fetch(new Request("https://aegis.example.workers.dev/healthz"), env());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: "ok", service: "trintech-aegis-cloud" });
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("x-frame-options")).toBe("DENY");
  });

  it("fails closed when required Access or database configuration is missing", async () => {
    const response = await worker.fetch(
      new Request("https://aegis.example.workers.dev/api/v1/me"),
      env({ ACCESS_AUD: "" }),
    );
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "service_not_configured" });
  });

  it("rejects API requests without a Cloudflare Access assertion", async () => {
    const response = await worker.fetch(
      new Request("https://aegis.example.workers.dev/api/v1/me"),
      env(),
    );
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });

  it("does not serve dashboard assets without an authenticated Access identity", async () => {
    const environment = env();
    const response = await worker.fetch(
      new Request("https://aegis.example.workers.dev/"),
      environment,
    );
    expect(response.status).toBe(401);
    expect((environment as { ASSETS: { fetch: ReturnType<typeof vi.fn> } }).ASSETS.fetch).not.toHaveBeenCalled();
  });


  it("accepts a correctly signed Access JWT for the exact allowlisted operator", async () => {
    const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    jwk.kid = "aegis-test-key-operator-allow";
    jwk.alg = "RS256";
    jwk.use = "sig";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ keys: [jwk] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    const token = await new SignJWT({ email: "OPERATOR@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: "aegis-test-key-operator-allow" })
      .setIssuer("https://allow-aegis.cloudflareaccess.com")
      .setAudience("test-audience")
      .setSubject("operator-subject")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    try {
      const response = await worker.fetch(
        new Request("https://aegis.example.workers.dev/api/v1/me", {
          headers: { "Cf-Access-Jwt-Assertion": token },
        }),
        env({ ACCESS_TEAM_DOMAIN: "allow-aegis.cloudflareaccess.com" }),
      );
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({
        email: "operator@example.com",
        role: "operator",
      });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("rejects a validly signed Access JWT for a different operator email", async () => {
    const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    jwk.kid = "aegis-test-key-operator-deny";
    jwk.alg = "RS256";
    jwk.use = "sig";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ keys: [jwk] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    const token = await new SignJWT({ email: "other@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: "aegis-test-key-operator-deny" })
      .setIssuer("https://deny-aegis.cloudflareaccess.com")
      .setAudience("test-audience")
      .setSubject("other-subject")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    try {
      const response = await worker.fetch(
        new Request("https://aegis.example.workers.dev/api/v1/me", {
          headers: { "Cf-Access-Jwt-Assertion": token },
        }),
        env({ ACCESS_TEAM_DOMAIN: "deny-aegis.cloudflareaccess.com" }),
      );
      expect(response.status).toBe(401);
    } finally {
      vi.unstubAllGlobals();
    }
  });



  it.each([
    ["wrong issuer", { issuer: "https://attacker.cloudflareaccess.com", audience: "test-audience", email: "operator@example.com", subject: "operator-subject", expiration: "5m" }],
    ["wrong audience", { issuer: "https://claims-aegis.cloudflareaccess.com", audience: "wrong-audience", email: "operator@example.com", subject: "operator-subject", expiration: "5m" }],
    ["expired token", { issuer: "https://claims-aegis.cloudflareaccess.com", audience: "test-audience", email: "operator@example.com", subject: "operator-subject", expiration: "-1s" }],
    ["missing subject", { issuer: "https://claims-aegis.cloudflareaccess.com", audience: "test-audience", email: "operator@example.com", subject: "", expiration: "5m" }],
    ["missing email", { issuer: "https://claims-aegis.cloudflareaccess.com", audience: "test-audience", email: "", subject: "operator-subject", expiration: "5m" }],
  ])("rejects Access JWT with %s", async (_label, claims) => {
    const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    const invalidClaimsKid = `aegis-invalid-claims-${crypto.randomUUID()}`;
    jwk.kid = invalidClaimsKid;
    jwk.alg = "RS256";
    jwk.use = "sig";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ keys: [jwk] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    let builder = new SignJWT(claims.email ? { email: claims.email } : {})
      .setProtectedHeader({ alg: "RS256", kid: invalidClaimsKid })
      .setIssuer(claims.issuer)
      .setAudience(claims.audience)
      .setIssuedAt();
    if (claims.subject) builder = builder.setSubject(claims.subject);
    const token = await builder.setExpirationTime(claims.expiration).sign(privateKey);

    try {
      const response = await worker.fetch(
        new Request("https://aegis.example.workers.dev/api/v1/me", {
          headers: { "Cf-Access-Jwt-Assertion": token },
        }),
        env({ ACCESS_TEAM_DOMAIN: "claims-aegis.cloudflareaccess.com" }),
      );
      expect(response.status).toBe(401);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("rejects a correctly signed token that uses an unapproved algorithm", async () => {
    const { publicKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    const wrongAlgorithmKid = `aegis-wrong-algorithm-${crypto.randomUUID()}`;
    jwk.kid = wrongAlgorithmKid;
    jwk.alg = "RS256";
    jwk.use = "sig";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ keys: [jwk] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    const token = await new SignJWT({ email: "operator@example.com" })
      .setProtectedHeader({ alg: "HS256", kid: wrongAlgorithmKid })
      .setIssuer("https://algorithm-aegis.cloudflareaccess.com")
      .setAudience("test-audience")
      .setSubject("operator-subject")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(new Uint8Array(32).fill(7));

    try {
      const response = await worker.fetch(
        new Request("https://aegis.example.workers.dev/api/v1/me", {
          headers: { "Cf-Access-Jwt-Assertion": token },
        }),
        env({ ACCESS_TEAM_DOMAIN: "algorithm-aegis.cloudflareaccess.com" }),
      );
      expect(response.status).toBe(401);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("scopes task reads to the authenticated operator subject", async () => {
    const queries: Array<{ sql: string; values: unknown[] }> = [];
    const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    jwk.kid = "aegis-owner-test-key";
    jwk.alg = "RS256";
    jwk.use = "sig";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ keys: [jwk] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    const token = await new SignJWT({ email: "operator@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: "aegis-owner-test-key" })
      .setIssuer("https://owner-aegis.cloudflareaccess.com")
      .setAudience("test-audience")
      .setSubject("operator-subject")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    try {
      const response = await worker.fetch(
        new Request("https://aegis.example.workers.dev/api/v1/tasks", {
          headers: { "Cf-Access-Jwt-Assertion": token },
        }),
        env({ DB: database(queries), ACCESS_TEAM_DOMAIN: "owner-aegis.cloudflareaccess.com" }),
      );
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ tasks: [] });
      const taskQuery = queries.find((entry) => entry.sql.includes("FROM tasks"));
      expect(taskQuery?.sql).toContain("WHERE owner_sub = ?");
      expect(taskQuery?.values).toContain("operator-subject");
    } finally {
      vi.unstubAllGlobals();
    }
  });


  it("scopes every operator-owned read endpoint to the authenticated subject", async () => {
    const queries: Array<{ sql: string; values: unknown[] }> = [];
    const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    jwk.kid = "aegis-all-reads-test-key";
    jwk.alg = "RS256";
    jwk.use = "sig";
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ keys: [jwk] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    const token = await new SignJWT({ email: "operator@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: "aegis-all-reads-test-key" })
      .setIssuer("https://allreads-aegis.cloudflareaccess.com")
      .setAudience("test-audience")
      .setSubject("operator-subject")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    const routes = [
      "/api/v1/leads",
      "/api/v1/approvals",
      "/api/v1/knowledge",
      "/api/v1/audit",
      "/api/v1/briefing",
      "/api/v1/knowledge/123e4567-e89b-12d3-a456-426614174000",
    ];

    try {
      for (const route of routes) {
        const response = await worker.fetch(
          new Request(`https://aegis.example.workers.dev${route}`, {
            headers: { "Cf-Access-Jwt-Assertion": token },
          }),
          env({ DB: database(queries), ACCESS_TEAM_DOMAIN: "allreads-aegis.cloudflareaccess.com" }),
        );
        expect([200, 404]).toContain(response.status);
      }

      const scopedReads = queries.filter(({ sql }) =>
        /FROM (?:leads|approval_requests|knowledge_items|audit_events|tasks)/i.test(sql),
      );
      expect(scopedReads.length).toBeGreaterThanOrEqual(9);
      for (const query of scopedReads) {
        expect(query.sql).toMatch(/(?:owner_sub|actor_sub) = \?/);
        expect(query.values).toContain("operator-subject");
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("does not permit non-read methods to reach the static asset handler", async () => {
    const response = await worker.fetch(
      new Request("https://aegis.example.workers.dev/", { method: "POST" }),
      env(),
    );
    expect(response.status).toBe(405);
  });
});
