/**
 * Persistent storage for budgets, rate limits, and audit logs.
 *
 * Supports three backends:
 * - memory (default, backward compatible)
 * - sqlite (file-based, zero dependencies via node:sqlite in Node 22.5+)
 * - sqlite-legacy (via better-sqlite3, requires npm install)
 *
 * In-memory mode is used when no database path is configured or when
 * the Node version doesn't support the built-in SQLite module.
 */

import { createHash } from "node:crypto";

// ---------------------------------------------------------------------------
// Storage interface
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} Storage
 * @property {function} put - (table, key, value) => void | Promise<void>
 * @property {function} get - (table, key) => any | Promise<any>
 * @property {function} del - (table, key) => void | Promise<void>
 * @property {function} flush - (table?) => void | Promise<void>
 * @property {function} close - () => void | Promise<void>
 */

// ---------------------------------------------------------------------------
// In-memory storage (default)
// ---------------------------------------------------------------------------

class MemoryStorage {
  constructor() {
    this.tables = new Map(); // table -> Map<key, value>
  }

  _table(name) {
    if (!this.tables.has(name)) this.tables.set(name, new Map());
    return this.tables.get(name);
  }

  put(table, key, value) {
    this._table(table).set(key, { value, updated: Date.now() });
  }

  get(table, key) {
    const t = this.tables.get(table);
    if (!t) return null;
    const entry = t.get(key);
    return entry ? entry.value : null;
  }

  del(table, key) {
    const t = this.tables.get(table);
    if (t) t.delete(key);
  }

  flush(table) {
    if (table) this.tables.delete(table);
    else this.tables.clear();
  }

  async close() { /* noop */ }
}

// ---------------------------------------------------------------------------
// SQLite storage (Node 22.5+ built-in, or better-sqlite3)
// ---------------------------------------------------------------------------

let sqliteModule = null;

async function loadSqlite() {
  if (sqliteModule) return sqliteModule;
  // Try Node 22.5+ built-in
  try {
    const mod = await import("node:sqlite");
    sqliteModule = mod;
    return mod;
  } catch {
    // Try better-sqlite3 (npm package)
    try {
      const mod = await import("better-sqlite3");
      sqliteModule = mod;
      return mod;
    } catch {
      throw new Error("No SQLite driver available. Install better-sqlite3 or use Node 22.5+.");
    }
  }
}

class SqliteStorage {
  constructor(dbPath = ":memory:") {
    this.path = dbPath;
    this.db = null;
  }

  async _init() {
    if (this.db) return;
    const mod = await loadSqlite();
    if (mod.DatabaseSync) {
      // Node 22.5+ built-in API
      this.db = new mod.DatabaseSync(this.path);
      this._run = (sql, ...params) => this.db.prepare(sql).run(...params);
      this._get = (sql, ...params) => this.db.prepare(sql).get(...params);
    } else if (mod.default) {
      // better-sqlite3 API
      this.db = new mod.default(this.path);
      this.db.pragma("journal_mode = WAL");
      this._run = (sql, ...params) => this.db.prepare(sql).run(...params);
      this._get = (sql, ...params) => this.db.prepare(sql).get(...params);
    }
    // Create tables
    this._run("CREATE TABLE IF NOT EXISTS kv (tbl TEXT NOT NULL, key TEXT NOT NULL, value TEXT, updated INTEGER, PRIMARY KEY (tbl, key))");
  }

  put(table, key, value) {
    this._run(
      "INSERT OR REPLACE INTO kv (tbl, key, value, updated) VALUES (?, ?, ?, ?)",
      table, key, JSON.stringify(value), Date.now()
    );
  }

  get(table, key) {
    const row = this._get("SELECT value FROM kv WHERE tbl = ? AND key = ?", table, key);
    if (!row) return null;
    try { return JSON.parse(row.value); } catch { return row.value; }
  }

  del(table, key) {
    this._run("DELETE FROM kv WHERE tbl = ? AND key = ?", table, key);
  }

  flush(table) {
    if (table) this._run("DELETE FROM kv WHERE tbl = ?", table);
    else this._run("DELETE FROM kv");
  }

  async close() {
    if (this.db) { this.db.close(); this.db = null; }
  }
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

/**
 * Create a storage backend based on configuration.
 *
 * @param {Object} config
 * @param {string} [config.backend] - "memory" (default) | "sqlite"
 * @param {string} [config.sqlitePath] - path to SQLite database file
 * @returns {Storage}
 */
export function createStorage(config = {}) {
  const backend = config.backend || "memory";

  if (backend === "sqlite") {
    const storage = new SqliteStorage(config.sqlitePath || "./gatekeeper.db");
    // Return a proxy that lazily initializes SQLite on first operation
    const initialized = {};
    return new Proxy(storage, {
      get(target, prop) {
        if (prop === "close" || prop === "put" || prop === "get" || prop === "del" || prop === "flush") {
          return async (...args) => {
            if (!initialized.db) { await target._init(); initialized.db = true; }
            return target[prop](...args);
          };
        }
        return target[prop];
      }
    });
  }

  return new MemoryStorage();
}
