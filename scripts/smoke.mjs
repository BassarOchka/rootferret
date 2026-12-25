// End-to-end check used by CI against a running, EMPTY dashboard:
//   SETUP_LOG=file node scripts/smoke.mjs token   reads the setup code from that log, creates an admin and a server, prints the agent token
//   node scripts/smoke.mjs check OS_ID [CONTAINER]   waits for that agent's report and inspects it
import { readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const base = process.env.DASHBOARD ?? "http://localhost:8081";
const file = path.join(tmpdir(), "rootferret-smoke.json");
const call = async (method, url, body, cookie) => {
  const res = await fetch(base + url, { method, headers: { "Content-Type": "application/json", ...(cookie ? { cookie } : {}) }, body: body && JSON.stringify(body) });
  if (!res.ok) throw new Error(`${method} ${url}: ${res.status} ${await res.text()}`);
  return { data: await res.json(), cookie: res.headers.get("set-cookie")?.split(";")[0] };
};

if (process.argv[2] === "token") {
  const code = /setup code: (\S+)/.exec(readFileSync(process.env.SETUP_LOG, "utf8"))?.[1];
  const { cookie } = await call("POST", "/api/setup", { code, username: "ci", password: "ci-password-123" });
  const { data } = await call("POST", "/api/servers", { name: "ci" }, cookie);
  writeFileSync(file, JSON.stringify({ cookie, id: data.id }));
  console.log(data.token);
} else {
  const { cookie, id } = JSON.parse(readFileSync(file, "utf8"));
  const os = process.argv[3];
  for (let i = 0; ; i++) {
    const { data: s } = await call("GET", `/api/servers/${id}`, null, cookie);
    const r = s.last_report;
    if ((!r?.apps_at || s.cve_coverage === "pending") && i < 300) { await new Promise((ok) => setTimeout(ok, 2000)); continue; }
    if (!r) throw new Error("no report arrived within 10 minutes");
    console.log(r.host, `packages=${r.packages.length}`, `cves=${s.cves.length}`, `coverage=${s.cve_coverage}`, r.metrics);
    for (const f of r.findings) console.log(f.severity.padEnd(5), f.check, "|", f.detail, f.paths.slice(0, 3));
    for (const a of r.apps) console.log("app  ", a.location, a.ecosystem, a.packages.length, a.note);
    const bad = [];
    if (process.argv[4] && !r.apps.some((a) => a.location.includes(process.argv[4]) && a.packages.length)) bad.push(`${process.argv[4]} not found among applications and containers`);
    if (os && r.host.os_id !== os) bad.push(`os_id is ${r.host.os_id}`);
    if (!r.packages.length) bad.push("no packages");
    if (r.findings.length < 8) bad.push(`only ${r.findings.length} checks ran`);
    if (r.findings.some((f) => f.check === "windows_checks")) bad.push("PowerShell checks failed");
    if (!r.metrics.listeners.length) bad.push("no listening ports");
    if (s.cve_coverage !== "covered") bad.push(`CVE coverage is ${s.cve_coverage}`);
    if (bad.length) throw new Error(bad.join("; "));
    console.log("OK");
    break;
  }
}
