/**
 * Audit Logger — structured JSONL, OTel-compatible, SIEM-ready.
 */
import { randomUUID } from "node:crypto";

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
      traceId: randomUUID(),
      spanId: randomUUID().slice(0, 8),
      startTime: Date.now(),
      name: toolCall.tool,
      attributes: { "mcp.server.name": toolCall.server, "mcp.tool.name": toolCall.tool },
    };
  }
}
