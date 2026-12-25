// Checks the REAL CVE sources: known vulnerable versions must be reported and
// fixed ones must not. Needs internet access. Run: npm run test:live
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fetchArch, matchArch } from "../lib/cve/arch.ts";
import { describe } from "../lib/cve/describe.ts";
import { fetchKev } from "../lib/cve/kev.ts";
import { fetchWindowsFixes, matchWindows } from "../lib/cve/msrc.ts";
import { osvLookup } from "../lib/cve/osv.ts";

const dir = mkdtempSync(path.join(tmpdir(), "rootferret-"));
let failed = 0;
async function check(name: string, fn: () => Promise<string>) {
  try {
    console.log(`OK    ${name}: ${await fn()}`);
  } catch (e: any) {
    failed++;
    console.log(`FAIL  ${name}: ${e.message}${e.cause ? ` (${e.cause.code ?? e.cause.message})` : ""}`);
  }
}
const must = (ok: unknown, msg: string) => { if (!ok) throw new Error(msg); };
const host = (os_id: string, os_version: string, pkg_manager: string, pretty_name = "") =>
  ({ hostname: "h", os_id, os_version, pretty_name, kernel: "none", arch: "amd64", uptime_seconds: 0, pkg_manager });

// [OS, version, package manager, package, vulnerable version, fixed version, CVE]
const REGRESSHION = "CVE-2024-6387";
const cases: [string, string, string, string, string, string, string][] = [
  ["debian", "12", "apt", "openssh", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", REGRESSHION],
  ["ubuntu", "22.04", "apt", "openssh", "1:8.9p1-3ubuntu0.9", "1:8.9p1-3ubuntu0.10", REGRESSHION],
  ["alpine", "3.20.0", "apk", "openssh", "9.7_p1-r3", "9.7_p1-r4", REGRESSHION],
  ["rhel", "9.4", "rpm", "openssh", "0:8.7p1-38.el9", "0:99-1.el9", REGRESSHION],
  ["rocky", "9.4", "rpm", "openssh", "0:8.7p1-38.el9", "0:99-1.el9", REGRESSHION],
  ["almalinux", "9.4", "rpm", "openssh", "0:8.7p1-38.el9", "0:99-1.el9", REGRESSHION],
  ["sles", "15.6", "rpm", "openssh", "0:9.6p1-150600.4.3", "0:99-1", REGRESSHION],
  ["opensuse-leap", "15.6", "rpm", "openssh", "0:9.6p1-150600.4.3", "0:99-1", REGRESSHION],
];
for (const [os, ver, mgr, name, vuln, fixed, cve] of cases) {
  await check(`${os} ${ver}`, async () => {
    const h = host(os, ver, mgr);
    const pkg = (version: string) => [{ name, version, source: name, source_version: version }];
    const r = await osvLookup([{ id: "old", location: "", host: h, packages: pkg(vuln) }, { id: "new", location: "", host: h, packages: pkg(fixed) }], dir);
    must(!r.errors.length, r.errors.join("; "));
    const hit = r.matches.get("old")!.find((m) => m.cve_id === cve);
    must(hit, `${cve} not reported for ${name} ${vuln} (${r.matches.get("old")!.length} other CVEs)`);
    must(!r.matches.get("new")!.some((m) => m.cve_id === cve), `${cve} wrongly reported for the fixed version`);
    must(hit!.severity !== "unknown", "severity is unknown");
    return `${cve} ${hit!.severity}, fixed in ${hit!.fixed_version}`;
  });
}
const apps: [string, string, string, string, string][] = [
  ["npm", "lodash", "4.17.20", "4.17.21", "CVE-2021-23337"],
  ["PyPI", "jinja2", "2.4.1", "99.0", "CVE-2019-10906"],
  ["Go", "golang.org/x/net", "0.10.0", "99.0.0", "CVE-2023-39325"],
  ["Go", "stdlib", "1.20.4", "99.0.0", "CVE-2023-39325"],
  ["Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "99.0.0", "CVE-2021-44228"],
  ["NuGet", "Newtonsoft.Json", "12.0.1", "99.0.0", "CVE-2024-21907"],
  ["Packagist", "phpmailer/phpmailer", "5.2.10", "99.0.0", "CVE-2016-10033"],
  ["RubyGems", "rack", "2.2.3", "99.0.0", "CVE-2022-30123"],
  ["Bitnami", "php", "8.1.10", "99.0.0", "CVE-2024-4577"],
  ["Bitnami", "node", "18.0.0", "99.0.0", "CVE-2023-44487"],
  ["crates.io", "time", "0.1.43", "99.0.0", "CVE-2020-26235"],
];
for (const [eco, name, vuln, fixed, cve] of apps) {
  await check(`${eco} ${name}`, async () => {
    const t = (id: string, version: string) => ({ id, location: "", eco, packages: [{ name, version }] });
    const r = await osvLookup([t("old", vuln), t("new", fixed)], dir);
    must(!r.errors.length, r.errors.join("; "));
    const hit = r.matches.get("old")!.find((m) => m.cve_id === cve);
    must(hit, `${cve} not reported for ${vuln} (${r.matches.get("old")!.length} other CVEs)`);
    must(!r.matches.get("new")!.some((m) => m.cve_id === cve), `${cve} wrongly reported for ${fixed}`);
    must(hit!.severity !== "unknown", "severity is unknown");
    return `${cve} ${hit!.severity}, fixed in ${hit!.fixed_version}`;
  });
}
await check("arch", async () => {
  const g = await fetchArch();
  must(g.length > 1000, `only ${g.length} groups`);
  const open = g.filter((x) => x.status === "Vulnerable").length;
  const old = matchArch(g, [{ name: "openssl", version: "1.1.1.a-1" }]);
  must(old.length > 5, `only ${old.length} CVEs for an old openssl`);
  return `${g.length} advisories, ${open} without a fix, ${old.length} CVEs for an old openssl`;
});
await check("windows", async () => {
  const { fixes, errors } = await fetchWindowsFixes(dir);
  must(fixes.length > 1000, `only ${fixes.length} fixes. ${errors.join("; ")}`);
  const n = (v: string) => matchWindows(fixes, host("windows", v, "windows", "Microsoft Windows Server 2022")).length;
  must(n("10.0.20348.1") > 100 && n("10.0.20348.999999") === 0, `unpatched ${n("10.0.20348.1")}, patched ${n("10.0.20348.999999")}`);
  return `${fixes.length} fixes, ${n("10.0.20348.1")} CVEs for an unpatched Server 2022${errors.length ? `; problems: ${errors.join("; ")}` : ""}`;
});
await check("CISA KEV", async () => {
  const { kev, error } = await fetchKev(dir);
  must(!error && kev.size > 1000 && kev.has("CVE-2021-44228"), error ?? `only ${kev.size} entries`);
  return `${kev.size} exploited CVEs`;
});
await check("descriptions", async () => {
  const t = (await describe([REGRESSHION], dir))[REGRESSHION];
  must(t?.length > 50, "no text");
  return `${t.slice(0, 80)}...`;
});
console.log(failed ? `\n${failed} check(s) failed` : "\nAll live sources work");
process.exit(failed ? 1 : 0);
