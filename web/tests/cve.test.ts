import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { cveAlert, render, shortPlace, STYLES } from "../lib/alert.ts";
import { matchArch } from "../lib/cve/arch.ts";
import { cvss3 } from "../lib/cve/cvss.ts";
import { parseKev } from "../lib/cve/kev.ts";
import { matchWindows, monthIds, reduceCvrf } from "../lib/cve/msrc.ts";
import { ecosystems, nearestFix, osvLookup, queriesFor, reduceVuln } from "../lib/cve/osv.ts";

const host = (os_id: string, os_version: string, pkg_manager = "", pretty_name = "") =>
  ({ hostname: "h", os_id, os_version, pretty_name, kernel: "", arch: "amd64", uptime_seconds: 0, pkg_manager });

test("cvss3 matches published scores", () => {
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10);
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"), 5.9); // CVE-2024-24786
  assert.equal(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
  assert.equal(cvss3("CVSS:4.0/AV:N"), null);
});

test("ecosystem names", () => {
  assert.deepEqual(ecosystems(host("ubuntu", "24.04")), ["Ubuntu:24.04:LTS"]);
  assert.deepEqual(ecosystems(host("ubuntu", "25.04")), ["Ubuntu:25.04"]);
  assert.deepEqual(ecosystems(host("debian", "12")), ["Debian:12"]);
  assert.deepEqual(ecosystems(host("rocky", "9.4")), ["Rocky Linux:9", "Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9::crb"]);
  assert.deepEqual(ecosystems(host("alpine", "3.20.3")), ["Alpine:v3.20"]);
  assert.equal(ecosystems(host("sles", "15.6"))![1], "SUSE:Linux Enterprise Module for Basesystem 15 SP6");
  assert.equal(ecosystems(host("fedora", "41")), null);
});

test("Rocky modules are not compared with Red Hat's", () => {
  const q = (version: string) => queriesFor(host("rocky", "8.10", "rpm"), { name: "nodejs", version }).map((x) => x.eco);
  assert.equal(q("1:18.0.0-1.el8").length, 4);
  assert.deepEqual(q("1:18.0.0-1.module+el8.9.0+1+abc"), ["Rocky Linux:8"]);
});

test("missing severities come from the GitHub advisory, then from the CVE record", async (t) => {
  const go = (cve: string, aliases: string[]) => ({ id: `GO-${cve}`, modified: "1", aliases: [cve, ...aliases], affected: [{ package: { ecosystem: "Go", name: "stdlib" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.20.10" }] }] }] });
  const recs: Record<string, any> = {
    "GO-CVE-2023-39325": go("CVE-2023-39325", ["GHSA-4374-p667-p6c8"]), "GO-CVE-2024-24790": go("CVE-2024-24790", []), "GO-CVE-2020-0001": go("CVE-2020-0001", []),
    "GHSA-4374-p667-p6c8": { id: "GHSA-4374-p667-p6c8", aliases: ["CVE-2023-39325"], database_specific: { severity: "HIGH" } },
    "CVE-2024-24790.json": { containers: { cna: {}, adp: [{ metrics: [{ other: {} }] }, { metrics: [{ cvssV3_1: { baseSeverity: "CRITICAL" } }] }] } },
  };
  const asked: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    asked.push(url);
    if (url.endsWith("/querybatch")) return Response.json({ results: [{ vulns: Object.keys(recs).filter((k) => k.startsWith("GO-")).map((id) => ({ id, modified: "1" })) }] });
    const r = recs[url.split("/").at(-1)!];
    return r ? Response.json(r) : new Response("", { status: 404 });
  });
  const dir = mkdtempSync(path.join(tmpdir(), "rf-"));
  const run = async () => (await osvLookup([{ id: "x", location: "", eco: "Go", packages: [{ name: "stdlib", version: "1.20.4" }] }], dir)).matches.get("x")!.map((m) => `${m.cve_id} ${m.severity} ${m.fixed_version}`).sort();
  const want = ["CVE-2020-0001 unknown 1.20.10", "CVE-2023-39325 high 1.20.10", "CVE-2024-24790 critical 1.20.10"];
  assert.deepEqual(await run(), want);
  assert.ok(asked.some((u) => u.endsWith("/cves/2024/24xxx/CVE-2024-24790.json")));
  asked.length = 0;
  assert.deepEqual(await run(), want); // from the cache
  assert.equal(asked.length, 1);
});

test("source name and version are used where advisories need them", () => {
  const p = { name: "libssl3", version: "1", source: "openssl", source_version: "2" };
  assert.deepEqual(queriesFor(host("debian", "12", "apt"), p), [{ eco: "Debian:12", name: "openssl", version: "2" }]);
  assert.deepEqual(queriesFor(host("almalinux", "9", "rpm"), p).map((q) => q.name), ["libssl3", "openssl"]);
});

test("only the running kernel is checked", () => {
  const deb = { ...host("debian", "12", "apt"), kernel: "6.1.0-13-amd64" };
  const img = (r: string) => ({ name: `linux-image-${r}`, version: "6.1.55-1", source: "linux-signed-amd64", source_version: "6.1.55+1" });
  assert.deepEqual(queriesFor(deb, img("6.1.0-13-amd64")), [{ eco: "Debian:12", name: "linux", version: "6.1.55-1" }]);
  assert.deepEqual(queriesFor(deb, img("6.1.0-10-amd64")), []);
  assert.deepEqual(queriesFor(deb, img("amd64")), []); // meta package
  assert.deepEqual(queriesFor(deb, { name: "linux-libc-dev", version: "6.1.55-1", source: "linux" }), []);
  const rh = { ...host("almalinux", "9.4", "rpm"), kernel: "5.14.0-427.el9.x86_64" };
  assert.equal(queriesFor(rh, { name: "kernel-core", version: "0:5.14.0-427.el9", source: "kernel" }).length, 2);
  assert.equal(queriesFor(rh, { name: "kernel-core", version: "0:5.14.0-362.el9", source: "kernel" }).length, 0);
});

test("advisory reduction", () => {
  const rh = reduceVuln({ id: "RHSA-2026:2302", modified: "m", upstream: ["CVE-2026-23490"], severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }], affected: [{ package: { ecosystem: "E", name: "x" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "0:4.1" }] }] }] });
  assert.deepEqual([rh.c, rh.s, rh.f["E|x"]], [["CVE-2026-23490"], "high", ["0:4.1"]]);
  const ub = reduceVuln({ id: "UBUNTU-CVE-2024-1", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }, { type: "Ubuntu", score: "low" }] });
  assert.deepEqual([ub.c, ub.s], [["CVE-2024-1"], "low"]);
  assert.equal(reduceVuln({ id: "DEBIAN-CVE-2005-1", affected: [{ ecosystem_specific: { urgency: "unimportant" } }] }).skip, true);
});

test("application advisories", () => {
  // trimmed copies of GO-2023-2102 and GHSA-5crp-9r3c-p9vr
  const go = reduceVuln({ id: "GO-2023-2102", aliases: ["CVE-2023-39325", "GHSA-4374-p667-p6c8"], affected: [{ package: { ecosystem: "Go", name: "stdlib" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.20.10" }, { introduced: "1.21.0-0" }, { fixed: "1.21.3" }] }] }] });
  assert.deepEqual([go.c, go.f["Go|stdlib"]], [["CVE-2023-39325"], ["1.20.10", "1.21.3"]]);
  assert.equal(nearestFix("1.20.4", go.f["Go|stdlib"]), "1.20.10");
  assert.equal(nearestFix("1.21.0", go.f["Go|stdlib"]), "1.21.3");
  assert.equal(nearestFix("1.0", undefined), null);
  assert.equal(reduceVuln({ id: "GHSA-5crp-9r3c-p9vr", database_specific: { severity: "HIGH" } }).s, "high");
  assert.equal(reduceVuln({ id: "MAL-2025-1" }).s, "critical");
  assert.equal(reduceVuln({ id: "X", affected: [{ package: { ecosystem: "npm", name: "a" }, ranges: [{ type: "GIT", events: [{ fixed: "abc" }] }] }] }).f["npm|a"], undefined);
});

test("real AlmaLinux and KEV formats", () => {
  const r = reduceVuln({ id: "ALSA-2026:A025", summary: "Critical: nginx security update", upstream: ["CVE-2026-123007"], related: ["CVE-2026-123007"] });
  assert.deepEqual([r.c, r.s], [["CVE-2026-123007"], "critical"]);
  assert.deepEqual(parseKev({ vulnerabilities: [{ cveID: "CVE-2026-156442", product: "CatDV" }] }), ["CVE-2026-156442"]);
  assert.throws(() => parseKev({ error: "blocked" }));
});

test("windows build comparison", () => {
  const doc = {
    ProductTree: { FullProductName: [{ ProductID: "11923", Value: "Windows Server 2022" }, { ProductID: "1", Value: "Windows 11 Version 24H2" }, { ProductID: "9", Value: "Microsoft Office" }] },
    Vulnerability: [{
      CVE: "CVE-2023-1", Threats: [{ Type: 3, Description: { Value: "Critical" }, ProductID: ["11923"] }],
      Remediations: [
        { Type: 2, SubType: "Security Update", FixedBuild: "10.0.20348.1970", Description: { Value: "5030216" }, ProductID: ["11923"] },
        { Type: 2, SubType: "AzureHotpatch", FixedBuild: "10.0.20348.1964", Description: { Value: "5030325" }, ProductID: ["11923"] },
        { Type: 2, SubType: "Security Update", FixedBuild: "16.0.1.1", Description: { Value: "x" }, ProductID: ["9"] },
      ],
    }],
  };
  const fixes = reduceCvrf(doc);
  assert.equal(fixes.length, 2);
  const win = (b: string, n = "Microsoft Windows Server 2022 Standard") => matchWindows(fixes, host("windows", b, "windows", n));
  assert.equal(win("10.0.20348.1960")[0].fixed_version, "10.0.20348.1970 (KB5030216)");
  assert.equal(win("10.0.20348.1960")[0].severity, "critical");
  assert.equal(win("10.0.20348.1970").length, 0);
  assert.equal(win("10.0.17763.1").length, 0);
  assert.equal(win("10.0.20348.1964").length, 0); // patched by the hotpatch
  assert.equal(win("10.0.20348.1965").length, 1); // above the hotpatch build, but not on the hotpatch track
  assert.deepEqual(monthIds(new Date("2026-01-15"), 2), ["2026-Jan", "2025-Dec"]);
});

test("arch groups", () => {
  const g = [{ packages: ["openssl"], status: "Fixed", severity: "High", fixed: "3.0.8-1", issues: ["CVE-1"] }, { packages: ["zlib"], status: "Vulnerable", severity: "Low", fixed: null, issues: ["CVE-2"] }, { packages: ["zlib"], status: "Not affected", issues: ["CVE-3"] }];
  const m = (v: string) => matchArch(g, [{ name: "openssl", version: v }, { name: "zlib", version: "1.3-1" }]).map((c) => c.cve_id);
  assert.deepEqual(m("3.0.7-4"), ["CVE-1", "CVE-2"]);
  assert.deepEqual(m("3.0.8-1"), ["CVE-2"]);
  assert.deepEqual(m("1:1.0-1"), ["CVE-2"]);
});

test("alerts are short, grouped by package and safe", () => {
  const c = (cve_id: string, pkg: string, severity: any, kev: boolean, location: string, installed = "2.8.1", fixed: string | null = "2.17.1"): any =>
    ({ cve_id, package: pkg, severity, kev, location, installed_version: installed, fixed_version: fixed });
  const log4j = "org.apache.logging.log4j:log4j-core";
  const dir = "/home/me/.minecraft/libraries/org/apache/logging/log4j/log4j-core";
  const a = cveAlert([
    c("CVE-2026-1", "krew", "critical", false, "/opt/krew"),
    c("CVE-2021-44228", log4j, "critical", true, `${dir}/2.8.1`, "2.8.1", "2.15.0"), c("CVE-2021-45046", log4j, "critical", true, `${dir}/2.8.1`), c("CVE-2021-45046", log4j, "critical", true, `${dir}/2.15.0`, "2.15.0"),
    c("CVE-2026-2", log4j, "high", false, `${dir}/2.8.1`),
    ...Array.from({ length: 300 }, (_, i) => c(`CVE-2025-${i + 1000}`, `<b>p${i}`, "high", false, "/srv/a")),
  ]);
  assert.equal(a.headline, "304 CVEs need attention");
  const text = render(a.lines, STYLES.plain);
  assert.match(text, /^2 exploited in attacks, 3 critical, 301 high\n/);
  assert.match(text, /log4j-core 2\.8\.1, 2\.15\.0, update to 2\.17\.1\nCVE-2021-44228, CVE-2021-45046, and 1 not known to be exploited\n\/home\/me\/\.minecraft\/…\/2\.8\.1 and 1 more place/);
  assert.match(text, /And 297 more packages\.$/);
  assert.ok(text.length < 900, String(text.length));
  assert.ok(render(a.lines, STYLES.telegram).includes("<b>&lt;b&gt;p0</b>"));
  const cut = render(Array.from({ length: 99 }, () => [{ b: "x".repeat(90) }]), STYLES.telegram, 500, [{ href: "http://d/", text: "Open" }]);
  assert.ok(cut.length <= 510 && cut.split("<b>").length === cut.split("</b>").length && cut.endsWith("</a>"));
  assert.equal(shortPlace("container web: /app/a/b/c/d/e/f"), "container web: /app/a/b/…/f");
});

test("Go advisories for other systems are recognized", () => {
  const v = (goos?: string[]) => ({ id: "GO-2022-0535", aliases: ["CVE-2020-0601"], affected: [{ package: { ecosystem: "Go", name: "stdlib" }, ecosystem_specific: { imports: [{ path: "crypto/x509", ...(goos ? { goos } : {}) }] } }] });
  assert.deepEqual(reduceVuln(v(["windows"])).os, ["windows"]);
  assert.equal(reduceVuln(v()).os, undefined);
  assert.equal(reduceVuln({ id: "GHSA-x", affected: [{}] }).os, undefined);
});
