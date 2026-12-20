import { describe, expect, it, vi } from "vitest";
import worker from "../src/index";

const env = (overrides: Record<string, unknown> = {}) =>
  ({
    DB: {},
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

  it("adds a restrictive CSP to static dashboard responses", async () => {
    const response = await worker.fetch(
      new Request("https://aegis.example.workers.dev/"),
      env(),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("content-security-policy")).toContain("default-src 'self'");
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(response.headers.get("x-frame-options")).toBe("DENY");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("does not permit non-read methods to reach the static asset handler", async () => {
    const response = await worker.fetch(
      new Request("https://aegis.example.workers.dev/", { method: "POST" }),
      env(),
    );
    expect(response.status).toBe(405);
  });
});
