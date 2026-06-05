import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MetricsRegistry, createStandardMetrics } from "../src/metrics.js";

describe("Counter", () => {
  it("increments and exports", () => {
    const reg = new MetricsRegistry();
    const c = reg.counter("test_total", "Test counter", ["label"]);
    c.inc({ label: "a" }, 1);
    c.inc({ label: "a" }, 2);
    c.inc({ label: "b" }, 1);
    const output = reg.export();
    assert.ok(output.includes('test_total{label="a"} 3'));
    assert.ok(output.includes('test_total{label="b"} 1'));
  });
});

describe("Histogram", () => {
  it("observes and exports buckets", () => {
    const reg = new MetricsRegistry();
    const h = reg.histogram("test_ms", "Test histogram", ["method"], [10, 100]);
    h.observe(5, { method: "GET" });
    h.observe(50, { method: "GET" });
    h.observe(200, { method: "GET" });
    const output = reg.export();
    assert.ok(output.includes('test_ms_bucket{method="GET",le="10"} 1'));
    assert.ok(output.includes('test_ms_bucket{method="GET",le="100"} 2'));
    assert.ok(output.includes('test_ms_bucket{method="GET",le="+Inf"} 3'));
  });
});

describe("Gauge", () => {
  it("sets and exports", () => {
    const reg = new MetricsRegistry();
    const g = reg.gauge("test_active", "Test gauge");
    g.set(42);
    const output = reg.export();
    assert.ok(output.includes("test_active 42"));
  });
});

describe("createStandardMetrics", () => {
  it("creates all standard gateway metrics without error", () => {
    const m = createStandardMetrics();
    m.requestsTotal.inc({ server: "github", tool: "read", decision: "allow" });
    m.requestDurationMs.observe(42, { server: "github", tool: "read" });
    m.authFailures.inc({ reason: "expired" });
    m.policyDenials.inc({ rule_id: "budget" });
    m.upstreamErrors.inc({ server: "github", status_code: "502" });
    m.budgetsActive.set(3);
    m.rateLimitsHit.inc();
    const output = m.reg.export();
    assert.ok(output.includes("mcp_gateway_requests_total"));
    assert.ok(output.includes("mcp_gateway_request_duration_ms"));
    assert.ok(output.includes("mcp_gateway_auth_failures_total"));
    assert.ok(output.includes("mcp_gateway_policy_denials_total"));
    assert.ok(output.includes("mcp_gateway_upstream_errors_total"));
    assert.ok(output.includes("mcp_gateway_budgets_active"));
    assert.ok(output.includes("mcp_gateway_rate_limits_hit"));
  });
});
