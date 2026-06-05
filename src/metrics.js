/**
 * Prometheus metrics exporter.
 *
 * Exposes a GET /metrics endpoint with Prometheus text format.
 * Counters and histograms are accumulated in-memory.
 * No external dependencies.
 */

// ---------------------------------------------------------------------------
// Metric primitives
// ---------------------------------------------------------------------------

class Counter {
  constructor(name, help, labels = []) {
    this.name = name;
    this.help = help;
    this.labelNames = labels;
    this.values = new Map(); // labelString -> count
  }

  inc(labels = {}, delta = 1) {
    const key = this._key(labels);
    this.values.set(key, (this.values.get(key) || 0) + delta);
  }

  _key(labels) {
    return this.labelNames.length === 0 ? "_" : this.labelNames.map(n => labels[n] || "").join("|");
  }

  _export() {
    const lines = [];
    lines.push(`# HELP ${this.name} ${this.help}`);
    lines.push(`# TYPE ${this.name} counter`);
    for (const [key, val] of this.values) {
      if (this.labelNames.length === 0) {
        lines.push(`${this.name} ${val}`);
      } else {
        const parts = key.split("|");
        const labelStr = this.labelNames.map((n, i) => `${n}="${parts[i]}"`).join(",");
        lines.push(`${this.name}{${labelStr}} ${val}`);
      }
    }
    return lines;
  }
}

class Histogram {
  constructor(name, help, labels = [], buckets = [10, 50, 100, 500, 1000, 5000]) {
    this.name = name;
    this.help = help;
    this.labelNames = labels;
    this.buckets = buckets.sort((a, b) => a - b);
    this.values = new Map(); // labelString -> { sum, count, bucketCounts: Map<bucket, count> }
  }

  observe(value, labels = {}) {
    const key = this._key(labels);
    if (!this.values.has(key)) {
      const bucketCounts = new Map();
      for (const b of this.buckets) bucketCounts.set(b, 0);
      this.values.set(key, { sum: 0, count: 0, bucketCounts });
    }
    const rec = this.values.get(key);
    rec.sum += value;
    rec.count++;
    for (const b of this.buckets) {
      if (value <= b) rec.bucketCounts.set(b, rec.bucketCounts.get(b) + 1);
    }
  }

  _key(labels) { return this.labelNames.length === 0 ? "_" : this.labelNames.map(n => labels[n] || "").join("|"); }

  _export() {
    const lines = [];
    lines.push(`# HELP ${this.name} ${this.help}`);
    lines.push(`# TYPE ${this.name} histogram`);
    for (const [key, rec] of this.values) {
      const labelPairs = this.labelNames.length === 0
        ? ""
        : `${this.labelNames.map((n, i) => `${n}="${key.split("|")[i]}"`).join(",")}`;
      for (const b of this.buckets) {
        const bc = rec.bucketCounts.get(b) || 0;
        const allLabels = [labelPairs, `le="${b}"`].filter(Boolean).join(",");
        lines.push(`${this.name}_bucket{${allLabels}} ${bc}`);
      }
      const allLabelsInf = [labelPairs, `le="+Inf"`].filter(Boolean).join(",");
      lines.push(`${this.name}_bucket{${allLabelsInf}} ${rec.count}`);
      const allLabelsNoLE = labelPairs ? `{${labelPairs}}` : "";
      lines.push(`${this.name}_sum${allLabelsNoLE} ${rec.sum}`);
      lines.push(`${this.name}_count${allLabelsNoLE} ${rec.count}`);
    }
    return lines;
  }
}

class Gauge {
  constructor(name, help) {
    this.name = name;
    this.help = help;
    this.value = 0;
  }

  set(v) { this.value = v; }
  inc(d = 1) { this.value += d; }
  dec(d = 1) { this.value -= d; }

  _export() {
    return [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} gauge`, `${this.name} ${this.value}`];
  }
}

// ---------------------------------------------------------------------------
// Metrics registry
// ---------------------------------------------------------------------------

export class MetricsRegistry {
  constructor() {
    this._metrics = [];
  }

  counter(name, help, labels) {
    const c = new Counter(name, help, labels);
    this._metrics.push(c);
    return c;
  }

  histogram(name, help, labels, buckets) {
    const h = new Histogram(name, help, labels, buckets);
    this._metrics.push(h);
    return h;
  }

  gauge(name, help) {
    const g = new Gauge(name, help);
    this._metrics.push(g);
    return g;
  }

  /**
   * Export all metrics in Prometheus text format.
   * @returns {string}
   */
  export() {
    return this._metrics.flatMap(m => m._export()).join("\n") + "\n";
  }
}

// ---------------------------------------------------------------------------
// Standard MCP gateway metrics
// ---------------------------------------------------------------------------

export function createStandardMetrics() {
  const reg = new MetricsRegistry();

  const requestsTotal = reg.counter("mcp_gateway_requests_total", "Total tool invocation requests", ["server", "tool", "decision"]);
  const requestDurationMs = reg.histogram("mcp_gateway_request_duration_ms", "Tool invocation latency in milliseconds", ["server", "tool"], [5, 10, 25, 50, 100, 250, 500, 1000]);
  const authFailures = reg.counter("mcp_gateway_auth_failures_total", "Authentication failures", ["reason"]);
  const policyDenials = reg.counter("mcp_gateway_policy_denials_total", "Policy evaluation denials", ["rule_id"]);
  const upstreamErrors = reg.counter("mcp_gateway_upstream_errors_total", "Upstream MCP server errors", ["server", "status_code"]);
  const budgetsActive = reg.gauge("mcp_gateway_budgets_active", "Number of active budget entries");
  const rateLimitsHit = reg.counter("mcp_gateway_rate_limits_hit", "Rate limit hits");

  return { reg, requestsTotal, requestDurationMs, authFailures, policyDenials, upstreamErrors, budgetsActive, rateLimitsHit };
}
