import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { cleanPolicy, defaultPolicies, policyOf, weakened } from "../lib/policy.ts";
import { normalizeReport } from "../lib/report.ts";
import { isSealed, seal, unseal } from "../lib/secret.ts";

const dir = mkdtempSync(path.join(tmpdir(), "rf-store-"));
process.env.ROOTFERRET_DATA_DIR = path.join(dir, "data");
process.env.ROOTFERRET_KEY_FILE = path.join(dir, "key", "secret.key");
const report = { host: { hostname: "h", os_id: "ubuntu", os_version: "24.04" }, packages: [{ name: "bash", version: "5" }], findings: [], config_hashes: { "/etc/passwd": "aa" }, metrics: null };
const old = {
  servers: [{ id: "s1", token: "TOKEN-1", name: "web", environment: "prod", project: "p", created_at: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z", last_report: report,
    cves: [{ cve_id: "CVE-1", package: "bash", installed_version: "5", fixed_version: null, severity: "high", source: "osv", ack_status: "ignored", ack_note: "n", ack_by: "a", ack_at: null }] }],
  settings: { llm: { provider: "openai", api_key: "sk-PLAIN", model: "m", base_url: "" }, telegram: { enabled: true, bot_token: "TG-PLAIN", chat_id: "1" } },
  users: [{ username: "admin", role: "admin", hash: "h", salt: "s" }], session_secret: "SESSION-PLAIN",
  events: [{ id: "e2", server_id: "s1", server_name: "web", type: "cve", severity: "crit", message: "new", created_at: "2026-01-02T00:00:00Z", acknowledged: false }, { id: "e1", server_id: "s1", server_name: "web", type: "cve", severity: "warn", message: "old", created_at: "2026-01-01T00:00:00Z", acknowledged: true }],
};
const { mkdirSync } = await import("node:fs");
mkdirSync(process.env.ROOTFERRET_DATA_DIR);
writeFileSync(path.join(process.env.ROOTFERRET_DATA_DIR, "db.json"), JSON.stringify(old));
const db = await import("../lib/db.ts");
const file = path.join(process.env.ROOTFERRET_DATA_DIR, "rootferret.db");
const g = globalThis as any;
const reopen = () => { g.__rfDb.sql.close(); g.__rfDb = undefined; };

test("db.json is imported completely", async () => {
  const d = await db.readDb();
  assert.equal(d.settings.llm.api_key, "sk-PLAIN");
  assert.equal(d.settings.email.port, 587); // defaults filled in
  assert.equal(d.users[0].username, "admin");
  assert.equal(d.session_secret, "SESSION-PLAIN");
  assert.deepEqual(d.events.map((e) => e.id), ["e2", "e1"]);
  assert.equal(d.serverByToken("TOKEN-1")?.id, "s1");
  assert.equal(d.serverByToken("nope"), undefined);
  assert.equal(d.servers[0].cves[0].ack_status, "ignored");
  assert.equal(d.servers[0].last_report?.packages[0].name, "bash");
  assert.ok(db.oldFileExists());
  db.deleteOldFile();
  assert.ok(!db.oldFileExists() && !existsSync(path.join(process.env.ROOTFERRET_DATA_DIR!, "db.json")));
});

test("no secret is readable in the files", () => {
  g.__rfDb.sql.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  const raw = readFileSync(file, "latin1");
  for (const s of ["sk-PLAIN", "TG-PLAIN", "SESSION-PLAIN", "TOKEN-1"]) assert.ok(!raw.includes(s), s);
  if (process.platform !== "win32") for (const f of [file, process.env.ROOTFERRET_KEY_FILE!]) assert.equal(statSync(f).mode & 0o777, 0o600);
});

test("changes are saved, failures are rolled back", async () => {
  await db.update((d) => { d.server("s1")!.name = "renamed"; d.settings.cve_sync_hours = 1; });
  assert.equal((await db.readDb()).server("s1")!.name, "renamed"); // the read cache noticed
  await assert.rejects(db.update((d) => { d.server("s1")!.name = "broken"; d.deleteServer("s1"); throw new Error("x"); }));
  reopen();
  const d = await db.readDb();
  assert.equal(d.server("s1")!.name, "renamed");
  assert.equal(d.settings.cve_sync_hours, 1);
  assert.equal(d.settings.llm.api_key, "sk-PLAIN");
});

test("only the newest 1000 events are kept", async () => {
  await db.update((d) => { for (let i = 0; i < 1100; i++) db.pushEvent(d, d.server("s1")!, "cve", "info", `n${i}`); });
  const e = (await db.readDb()).events;
  assert.equal(e.length, 1000);
  assert.equal(e[0].message, "n1099");
});

test("a lost key hides secrets, and saving keeps them for when it returns", async () => {
  const key = readFileSync(process.env.ROOTFERRET_KEY_FILE!, "utf8");
  chmodSync(process.env.ROOTFERRET_KEY_FILE!, 0o600);
  writeFileSync(process.env.ROOTFERRET_KEY_FILE!, "ab".repeat(32));
  reopen();
  let d = await db.readDb();
  assert.ok(isSealed(d.settings.llm.api_key));
  assert.equal(d.session_secret, "");
  assert.equal(d.users.length, 1);
  await db.update((x) => { x.settings.llm.model = "other"; });
  writeFileSync(process.env.ROOTFERRET_KEY_FILE!, key);
  reopen();
  d = await db.readDb();
  assert.equal(d.settings.llm.api_key, "sk-PLAIN");
  assert.equal(d.settings.llm.model, "other");
});

test("sealed values are tied to their field", () => {
  const k = Buffer.alloc(32, 1);
  const v = seal(k, "a", "secret");
  assert.equal(unseal(k, "a", v), "secret");
  assert.equal(unseal(k, "b", v), v);
  assert.notEqual(seal(k, "a", "secret"), v);
  assert.equal(seal(k, "a", ""), "");
});

test("a hostile report can't break the dashboard", () => {
  const r = normalizeReport({
    host: { hostname: "x", os_version: { a: 1 }, os_id: null }, packages: [null, 5, { name: ["x"] }, { name: "ok", version: 7 }, { name: "a".repeat(9999), version: "1" }],
    findings: [null, { severity: "evil", paths: "no", verify: [{}] }], metrics: { listeners: { length: 3 }, load1: "NaN" }, config_hashes: ["a"], apps: [{ packages: "x", host: "y" }], apps_at: "soon",
  });
  assert.equal(r.host.os_version, "");
  assert.deepEqual(r.packages.map((p) => p.name.length), [2, 300]);
  assert.equal(r.findings[0].severity, "info");
  assert.deepEqual(r.metrics?.listeners, []);
  assert.equal(r.metrics?.load1, 0);
  assert.equal(r.apps_at, null);
  assert.deepEqual(r.apps[0].packages, []);
  assert.doesNotThrow(() => normalizeReport(null));
});

test("the schema version guards against downgrades", () => {
  const s = new DatabaseSync(file, { readOnly: true });
  assert.equal((s.prepare("PRAGMA user_version").get() as any).user_version, 1);
  s.close();
});

test("policies", () => {
  const all = defaultPolicies();
  assert.equal(policyOf(all, {}).id, "auto");
  assert.equal(policyOf(all, { policy_id: "deleted" }).id, "auto");
  assert.equal(policyOf(all, { policy_id: "docker" }).modules.images, "on");
  assert.equal(cleanPolicy("x", { name: " " }), null);
  const p = cleanPolicy("x", { name: "a", scan_hours: 9999, modules: { apps: "off", images: "/bin/sh", evil: "on" } })!;
  assert.deepEqual([p.scan_hours, p.modules.apps, p.modules.images, "evil" in p.modules], [24, "off", "auto", false]);
  assert.deepEqual(weakened(all[0], { ...p, scan_hours: 0 }), ["Applications", "the daily scan"]);
  assert.deepEqual(weakened(p, all[0]), []);
});
