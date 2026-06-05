import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createStorage } from "../src/storage.js";

describe("MemoryStorage", () => {
  it("stores and retrieves values", async () => {
    const s = createStorage();
    s.put("budgets", "user1", { toolCount: 5, maxTools: 50 });
    assert.deepEqual(s.get("budgets", "user1"), { toolCount: 5, maxTools: 50 });
  });

  it("returns null for missing keys", () => {
    const s = createStorage();
    assert.equal(s.get("nonexistent", "key"), null);
  });

  it("deletes keys", () => {
    const s = createStorage();
    s.put("test", "k", "v");
    s.del("test", "k");
    assert.equal(s.get("test", "k"), null);
  });

  it("flushes a single table", () => {
    const s = createStorage();
    s.put("a", "k", 1);
    s.put("b", "k", 2);
    s.flush("a");
    assert.equal(s.get("a", "k"), null);
    assert.equal(s.get("b", "k"), 2);
  });

  it("flushes all tables", () => {
    const s = createStorage();
    s.put("a", "k", 1);
    s.put("b", "k", 2);
    s.flush();
    assert.equal(s.get("a", "k"), null);
    assert.equal(s.get("b", "k"), null);
  });

  it("isolates tables", () => {
    const s = createStorage();
    s.put("t1", "k", "v1");
    s.put("t2", "k", "v2");
    assert.equal(s.get("t1", "k"), "v1");
    assert.equal(s.get("t2", "k"), "v2");
  });

  it("overwrites existing values", () => {
    const s = createStorage();
    s.put("t", "k", "old");
    s.put("t", "k", "new");
    assert.equal(s.get("t", "k"), "new");
  });

  it("closes without error", async () => {
    const s = createStorage();
    await s.close();
    // No error = pass
  });
});
