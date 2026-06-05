/**
 * Audit Logger — structured JSONL, OTel-compatible, SIEM-ready.
 */
export class AuditLogger {
  constructor({ output = "stdout", format = "jsonl" } = {}) {
    this.output = output;
    this.format = format;
  }

  log(entry) {
    const record = {
      timestamp: new Date().toISOString(),
      ...entry,
    };
    if (this.format === "jsonl") {
      process.stdout.write(JSON.stringify(record) + "\n");
    }
    return record;
  }

  trace(toolCall) {
    return {
      traceId: crypto.randomUUID(),
      spanId: crypto.randomUUID().slice(0, 8),
      startTime: Date.now(),
      name: toolCall.tool,
      attributes: { "mcp.server.name": toolCall.server, "mcp.tool.name": toolCall.tool },
    };
  }
}
