// SQLite storage, for one dashboard process. Large documents (a server with
// its last report and CVEs) are kept as JSON in a row of their own.
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, rmSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { defaultPolicies } from "./policy.ts";
import { normalizeReport } from "./report.ts";
import { isSealed, loadKey, seal, unseal } from "./secret.ts";
import type { AppEvent, CveMatch, Environment, Policy, Server, Settings, User } from "./types";

export const DATA_DIR = process.env.ROOTFERRET_DATA_DIR || path.join(process.cwd(), "data");
const FILE = path.join(DATA_DIR, "rootferret.db");
const KEY_FILE = process.env.ROOTFERRET_KEY_FILE || path.join(DATA_DIR, "secret.key");
const OLD_FILE = path.join(DATA_DIR, "db.json"); // used up to 0.4
const OLD_IMPORTED = `${OLD_FILE}.imported`;
const MAX_EVENTS = 1000;

export const defaultSettings: Settings = {
  llm: { provider: "", api_key: "", model: "", base_url: "" },
  slack: { enabled: false, webhook_url: "" },
  telegram: { enabled: false, bot_token: "", chat_id: "" },
  webhook: { enabled: false, url: "" },
  email: { enabled: false, host: "", port: 587, secure: false, user: "", password: "", from: "", to: "" },
  alerts: { min_cve_severity: "critical", findings: true, config_changes: true, offline_minutes: 30, dashboard_url: "" },
  cve_sync_hours: 6,
  ldap: {
    enabled: false, url: "", domain: "", user_dn_template: "", base_dn: "",
    allowed_group_dn: "", admin_group_dn: "", skip_tls_verify: false,
  },
};

/** Settings that are encrypted in the database and never sent to the browser. */
export const SECRETS: [keyof Settings, string][] = [
  ["llm", "api_key"], ["slack", "webhook_url"], ["telegram", "bot_token"], ["webhook", "url"], ["email", "password"],
];

/** Fill in missing keys, one level deep (which is as deep as Settings goes). */
export function mergeSettings(base: Settings, patch: any): Settings {
  const out: any = structuredClone(base);
  for (const k of Object.keys(base) as (keyof Settings)[]) {
    const v = patch?.[k];
    if (v === undefined) continue;
    out[k] = typeof base[k] === "object" ? { ...(base[k] as object), ...v } : v;
  }
  return out;
}

export const hashToken = (token: string) => createHash("sha256").update(token).digest("hex");

interface Meta {
  settings: Settings;
  users: User[];
  session_secret: string;
  cve_synced_at: string | null;
  cve_sync_errors: string[];
  policies: Policy[];
}
const EMPTY: Meta = { settings: defaultSettings, users: [], session_secret: "", cve_synced_at: null, cve_sync_errors: [], policies: defaultPolicies() };

interface Conn { sql: DatabaseSync; key: Buffer; servers: Map<string, { rev: number; value: Server }> }
// Next.js bundles routes and the scheduler separately, so module-level state
// is duplicated. The connection has to live on globalThis to be shared.
const g = globalThis as unknown as { __rfDb?: Conn };

function connect(): Conn {
  if (g.__rfDb) return g.__rfDb;
  mkdirSync(DATA_DIR, { recursive: true });
  if (!existsSync(FILE)) closeSync(openSync(FILE, "a", 0o600));
  chmodSync(FILE, 0o600);
  const key = loadKey(KEY_FILE);
  const sql = new DatabaseSync(FILE);
  try {
    sql.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON; PRAGMA busy_timeout = 5000");
    const conn: Conn = { sql, key, servers: new Map() };
    const { user_version } = sql.prepare("PRAGMA user_version").get() as { user_version: number };
    if (user_version > 1) throw new Error("this database was written by a newer version of RootFerret");
    if (user_version === 0) create(conn);
    if (existsSync(OLD_FILE)) {
      renameSync(OLD_FILE, OLD_IMPORTED);
      console.log(`Imported db.json. The old file is kept as ${OLD_IMPORTED}: it holds unencrypted keys, so delete it on the Settings page once everything works.`);
    }
    g.__rfDb = conn;
    return conn;
  } catch (e) {
    sql.close();
    throw e;
  }
}

function create(c: Conn) {
  // A damaged db.json must stop the start. Treating it as empty would re-open
  // first-run setup.
  const old = existsSync(OLD_FILE) ? JSON.parse(readFileSync(OLD_FILE, "utf8")) : null;
  transaction(c, () => {
    c.sql.exec(`
      CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE servers (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE, rev INTEGER NOT NULL, data TEXT NOT NULL);
      CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, server_id TEXT NOT NULL, server_name TEXT NOT NULL, type TEXT NOT NULL,
        severity TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL, acknowledged INTEGER NOT NULL);
      PRAGMA user_version = 1`);
    if (old) importJson(new Db(c), old);
  });
}

function importJson(db: Db, d: any) {
  const s = d.settings ?? {};
  if (s.llm_provider !== undefined && !s.llm) { // 0.1
    s.llm = { provider: s.llm_provider, api_key: s.llm_api_key ?? "", model: s.llm_model ?? "", base_url: s.llm_base_url ?? "" };
  }
  db.settings = mergeSettings(defaultSettings, s);
  db.users = d.users ?? [];
  db.session_secret = d.session_secret ?? "";
  db.cve_synced_at = d.cve_synced_at ?? null;
  db.cve_sync_errors = d.cve_sync_errors ?? [];
  for (const { token, ...x } of d.servers ?? []) {
    db.addServer({
      ...newServer("", "", "").server, ...x,
      last_report: x.last_report ? normalizeReport(x.last_report) : null,
      cves: (x.cves ?? []).map((c: any): CveMatch => ({ kev: false, location: "", ack_status: "open", ack_note: "", ack_by: "", ack_at: null, ...c })),
    }, token);
  }
  for (const e of [...(d.events ?? [])].reverse()) db.addEvent(e);
  db.flush();
}

function transaction<T>(c: Conn, fn: () => T): T {
  c.sql.exec("BEGIN IMMEDIATE");
  try {
    const out = fn();
    c.sql.exec("COMMIT");
    return out;
  } catch (e) {
    c.sql.exec("ROLLBACK");
    throw e;
  }
}

/** The database as one object. Only what is touched gets loaded. Objects from
 *  readDb() are shared and must not be modified; changes belong in update(). */
export class Db {
  #c: Conn;
  #meta = new Map<keyof Meta, { before: string; value: any }>();
  #servers = new Map<string, { before: string; value: Server }>();
  #writing: boolean;

  constructor(c: Conn, writing = true) {
    this.#c = c;
    this.#writing = writing;
  }

  #load<K extends keyof Meta>(k: K): { before: string; value: Meta[K] } {
    const hit = this.#meta.get(k);
    if (hit) return hit;
    const row = this.#c.sql.prepare("SELECT value FROM meta WHERE key = ?").get(k) as { value: string } | undefined;
    let value: any = row ? JSON.parse(row.value) : structuredClone(EMPTY[k]);
    if (k === "settings") {
      value = mergeSettings(defaultSettings, value);
      for (const [a, b] of SECRETS) value[a][b] = unseal(this.#c.key, `${a}.${b}`, value[a][b]);
    }
    if (k === "session_secret") {
      value = unseal(this.#c.key, k, value);
      if (isSealed(value)) value = ""; // another key: everyone signs in again
    }
    const m = { before: row ? JSON.stringify(value) : "", value };
    this.#meta.set(k, m);
    return m;
  }
  get settings() { return this.#load("settings").value; }
  set settings(v) { this.#load("settings").value = v; }
  get users() { return this.#load("users").value; }
  set users(v) { this.#load("users").value = v; }
  get session_secret() { return this.#load("session_secret").value; }
  set session_secret(v) { this.#load("session_secret").value = v; }
  get cve_synced_at() { return this.#load("cve_synced_at").value; }
  set cve_synced_at(v) { this.#load("cve_synced_at").value = v; }
  get cve_sync_errors() { return this.#load("cve_sync_errors").value; }
  set cve_sync_errors(v) { this.#load("cve_sync_errors").value = v; }
  get policies() { return this.#load("policies").value; }
  set policies(v) { this.#load("policies").value = v; }

  /** All servers, oldest first. Read only. */
  get servers(): Server[] {
    const rows = this.#c.sql.prepare("SELECT id FROM servers ORDER BY seq").all() as { id: string }[];
    const ids = new Set(rows.map((r) => r.id));
    for (const id of this.#c.servers.keys()) if (!ids.has(id)) this.#c.servers.delete(id);
    return rows.map((r) => this.#shared(r.id)!);
  }
  #shared(id: string): Server | undefined {
    const cache = this.#c.servers;
    const rev = (this.#c.sql.prepare("SELECT rev FROM servers WHERE id = ?").get(id) as { rev: number } | undefined)?.rev;
    if (rev === undefined) return undefined;
    const hit = cache.get(id);
    if (hit?.rev === rev) return hit.value;
    const value = JSON.parse((this.#c.sql.prepare("SELECT data FROM servers WHERE id = ?").get(id) as { data: string }).data);
    cache.set(id, { rev, value });
    return value;
  }
  server(id: string): Server | undefined {
    if (!this.#writing) return this.#shared(id);
    const hit = this.#servers.get(id);
    if (hit) return hit.value;
    const row = this.#c.sql.prepare("SELECT data FROM servers WHERE id = ?").get(id) as { data: string } | undefined;
    if (!row) return undefined;
    const value = JSON.parse(row.data);
    this.#servers.set(id, { before: row.data, value });
    return value;
  }
  serverByToken(token: string): Server | undefined {
    const row = this.#c.sql.prepare("SELECT id FROM servers WHERE token_hash = ?").get(hashToken(token)) as { id: string } | undefined;
    return row && this.server(row.id);
  }
  addServer(s: Server, token: string) {
    this.#c.sql.prepare("INSERT INTO servers (id, token_hash, rev, data) VALUES (?, ?, 1, ?)").run(s.id, hashToken(token), JSON.stringify(s));
  }
  deleteServer(id: string): boolean {
    this.#servers.delete(id);
    return Number(this.#c.sql.prepare("DELETE FROM servers WHERE id = ?").run(id).changes) > 0;
  }

  /** Newest first. */
  get events(): AppEvent[] {
    return this.#c.sql.prepare("SELECT id, server_id, server_name, type, severity, message, created_at, acknowledged FROM events ORDER BY seq DESC").all()
      .map((e: any) => ({ ...e, acknowledged: !!e.acknowledged }));
  }
  addEvent(e: AppEvent) {
    this.#c.sql.prepare("INSERT INTO events (id, server_id, server_name, type, severity, message, created_at, acknowledged) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(e.id, e.server_id, e.server_name, e.type, e.severity, e.message, e.created_at, e.acknowledged ? 1 : 0);
    this.#c.sql.prepare("DELETE FROM events WHERE seq <= (SELECT max(seq) FROM events) - ?").run(MAX_EVENTS);
  }
  acknowledgeEvents(ids: string[] | "all") {
    if (ids === "all") this.#c.sql.exec("UPDATE events SET acknowledged = 1");
    else for (const id of ids) this.#c.sql.prepare("UPDATE events SET acknowledged = 1 WHERE id = ?").run(id);
  }

  /** Writes what changed. Called by update(). */
  flush() {
    for (const [k, m] of this.#meta) {
      if (JSON.stringify(m.value) === m.before) continue;
      let out = m.value;
      if (k === "settings") {
        out = structuredClone(out);
        for (const [a, b] of SECRETS) out[a][b] = seal(this.#c.key, `${a}.${b}`, out[a][b]);
      } else if (k === "session_secret") out = seal(this.#c.key, k, out);
      this.#c.sql.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value").run(k, JSON.stringify(out));
    }
    for (const [id, s] of this.#servers) {
      const data = JSON.stringify(s.value);
      if (data !== s.before) this.#c.sql.prepare("UPDATE servers SET data = ?, rev = rev + 1 WHERE id = ?").run(data, id);
    }
  }
}

export async function readDb(): Promise<Db> {
  return new Db(connect(), false);
}

/** Runs fn in a transaction. fn has to be synchronous: SQLite has one writer. */
export async function update<T>(fn: (db: Db) => T extends Promise<any> ? never : T): Promise<T> {
  const c = connect();
  return transaction(c, () => {
    const db = new Db(c);
    const out = fn(db);
    db.flush();
    return out as T;
  });
}

export const oldFileExists = () => existsSync(OLD_IMPORTED);
export const deleteOldFile = () => rmSync(OLD_IMPORTED, { force: true });

/** The token is returned separately: only its hash is stored. */
export function newServer(name: string, environment: Environment, project: string, policy_id = "auto"): { server: Server; token: string } {
  return {
    token: randomBytes(24).toString("hex"),
    server: {
      id: randomBytes(8).toString("hex"),
      name, environment, project, policy_id,
      created_at: new Date().toISOString(),
      last_report: null, last_seen: null, offline_alerted: false, scan_requested: false,
      cves: [], cve_coverage: "pending", cve_apps_at: null,
    },
  };
}

export function pushEvent(db: Db, server: Pick<Server, "id" | "name">, type: AppEvent["type"], severity: AppEvent["severity"], message: string) {
  db.addEvent({
    id: randomBytes(8).toString("hex"),
    server_id: server.id, server_name: server.name,
    type, severity, message, created_at: new Date().toISOString(), acknowledged: false,
  });
}

/** A server as the API shows it: without the hashes of its config files. */
export function publicServer(s: Server) {
  if (!s.last_report) return s;
  const { config_hashes: _, ...report } = s.last_report;
  return { ...s, last_report: report };
}
