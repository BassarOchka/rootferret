// OSV.dev aggregates the distros' own advisories (Debian, Ubuntu, Red Hat,
// Rocky, Alma, SUSE, Alpine) and compares versions with each distro's rules.
import { mkdir, readFile, rename, rm, writeFile } from "fs/promises";
import path from "path";
import type { CveRaw, CveSeverity, HostFacts, Package } from "../types.ts";
import { cvss3, scoreToSeverity } from "./cvss.ts";
import { compareLoose } from "./version.ts";

const API = "https://api.osv.dev/v1";
const BATCH = 500;
const PARALLEL = 20;

/** OSV ecosystem names for a host, or null if OSV has no data for its OS. */
export function ecosystems(h: HostFacts): string[] | null {
  const major = h.os_version.split(".")[0];
  switch (h.os_id) {
    case "debian":
      return /^\d+$/.test(major) ? [`Debian:${major}`] : null; // testing/sid has no VERSION_ID
    case "ubuntu": {
      const [y, m] = h.os_version.split(".");
      return [`Ubuntu:${h.os_version}${Number(y) % 2 === 0 && m === "04" ? ":LTS" : ""}`];
    }
    case "alpine":
      return [`Alpine:v${h.os_version.split(".").slice(0, 2).join(".")}`];
    case "rocky":
      // Rocky rebuilds RHEL packages under the same versions, but its own feed has
      // gaps: regreSSHion (CVE-2024-6387) is missing. Red Hat's advisories fill them.
      return [`Rocky Linux:${major}`, ...ecosystems({ ...h, os_id: "rhel" })!];
    case "almalinux":
      return [`AlmaLinux:${major}`];
    case "rhel": {
      const v = Number(major) >= 10 ? h.os_version : major; // RHEL 10+ CPEs include the minor version
      return ["baseos", "appstream", "crb"].map((r) => `Red Hat:enterprise_linux:${v}::${r}`);
    }
    case "sles": {
      // SLE 15 ships most packages through modules, each its own ecosystem.
      const [maj, sp] = h.os_version.split(".");
      const v = sp && sp !== "0" ? `${maj} SP${sp}` : maj;
      const eco = [`SUSE:Linux Enterprise Server ${v}`];
      if (maj === "15") for (const mod of ["Basesystem", "Server Applications", "Development Tools", "Web and Scripting"]) eco.push(`SUSE:Linux Enterprise Module for ${mod} ${v}`);
      return eco;
    }
    case "opensuse-leap":
      return [`openSUSE:Leap ${h.os_version}`];
    case "opensuse-tumbleweed":
      return ["openSUSE:Tumbleweed"];
  }
  return null;
}

/** Something to look up: an OS (host) or an application ecosystem (eco). */
export interface Target { id: string; location: string; host?: HostFacts; eco?: string; goos?: string; packages: Package[] }

/** Application ecosystems the agent reports, named as OSV names them. */
export const APP_ECOSYSTEMS = ["npm", "PyPI", "Go", "Maven", "Packagist", "RubyGems", "crates.io", "NuGet", "Bitnami"];

interface Query { eco: string; name: string; version: string }
const qkey = (q: Query) => `${q.eco}|${q.name}|${q.version}`;

/** Kernel CVEs matter for the kernel that is RUNNING. Headers contain no kernel
 *  code, and other installed kernels do nothing until the next boot. */
function isRelevantKernel(h: HostFacts, p: Package): boolean {
  if (/^(linux-(libc-dev|headers|kbuild|doc|source|tools-common)|kernel-(headers|devel|doc|srpm-macros))/.test(p.name)) return false;
  if (/^linux-(image|modules|buildinfo|tools|cloud-tools)/.test(p.name)) return p.name.includes(h.kernel);
  if (/^kernel(-rt|-uek)?(-core|-modules.*)?$/.test(p.name) && h.pkg_manager === "rpm") return h.kernel.startsWith(p.version.replace(/^\d+:/, ""));
  return true;
}

/** Advisories name the source package in some distros and the binary package
 *  in others; RPM hosts are therefore asked about both. */
export function queriesFor(h: HostFacts, p: Package): Query[] {
  // Rocky's module builds are numbered differently from Red Hat's, so they can't be compared.
  const ecos = (ecosystems(h) ?? []).filter((e) => !(h.os_id === "rocky" && p.version.includes(".module+") && e.startsWith("Red Hat")));
  const rpm = h.pkg_manager === "rpm";
  if (!isRelevantKernel(h, p)) return [];
  // Signed kernel images are built from "linux-signed*", but advisories say "linux".
  const signed = /^linux-signed(-\w+)?$/.test(p.source ?? "");
  const src = signed ? "linux" : p.source || p.name;
  const names = rpm ? [...new Set([p.name, src])] : [src];
  const version = rpm || signed ? p.version : p.source_version || p.version;
  return ecos.flatMap((eco) => names.map((name) => ({ eco, name, version })));
}

async function api(url: string, init?: RequestInit): Promise<any> {
  for (let i = 0; ; i++) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(60_000) });
      if (res.ok) return await res.json();
      const err = new Error(`OSV returned ${res.status} for ${url.replace(API, "")}`);
      if (res.status < 500 && res.status !== 429) throw Object.assign(err, { fatal: true });
      throw err;
    } catch (e: any) {
      if (e.fatal || i >= 3) throw e;
      await new Promise((r) => setTimeout(r, 1000 * 2 ** i));
    }
  }
}

async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>) {
  const queue = items[Symbol.iterator]();
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    for (const x of queue) await fn(x);
  }));
}

/** Compact form of an advisory, kept on disk so it is downloaded once. */
export interface Rec { m: string; c: string[]; s: CveSeverity; f: Record<string, string[]>; a?: string; skip?: boolean; os?: string[] }

const SEV: Record<string, CveSeverity> = {
  critical: "critical", high: "high", important: "high", medium: "medium", moderate: "medium", low: "low", negligible: "low",
};

export function reduceVuln(v: any): Rec {
  const pick = (ids: string[]) => [...new Set(ids.flatMap((x) => String(x).match(/CVE-\d{4}-\d+/g) ?? []))];
  let cves = pick([v.id, ...(v.aliases ?? []), ...(v.upstream ?? [])]);
  if (!cves.length) cves = pick(v.related ?? []); // "related" can also mean "similar", so it is the last resort
  let sev: CveSeverity = "unknown";
  const sevs: { type: string; score: string }[] = [...(v.severity ?? []), ...(v.affected ?? []).flatMap((a: any) => a.severity ?? [])];
  const vendor = sevs.find((s) => SEV[String(s.score).toLowerCase()]);
  const v3 = sevs.filter((s) => s.type === "CVSS_V3").map((s) => cvss3(s.score) ?? 0);
  if (vendor) sev = SEV[vendor.score.toLowerCase()];
  else if (v3.length) sev = scoreToSeverity(Math.max(...v3));
  else sev = SEV[String(v.database_specific?.severity ?? "").toLowerCase()] ?? SEV[(/^(\w+): /.exec(v.summary ?? "")?.[1] ?? "").toLowerCase()] ?? "unknown"; // AlmaLinux: "Important: nginx security update"
  if (/^MAL-/.test(v.id)) sev = "critical"; // a package published to do harm
  const fixed: Record<string, string[]> = {};
  for (const a of v.affected ?? []) {
    for (const r of a.ranges ?? []) if (r.type !== "GIT") for (const e of r.events ?? []) if (e.fixed) (fixed[`${a.package?.ecosystem}|${a.package?.name}`] ??= []).push(e.fixed);
  }
  const urg = (v.affected ?? []).map((a: any) => a.ecosystem_specific?.urgency).filter(Boolean);
  const skip = !!v.withdrawn || (urg.length > 0 && urg.every((u: string) => u === "unimportant"));
  // Go says when only some systems are affected, such as CVE-2020-0601: Windows
  const uses: any[] = (v.affected ?? []).flatMap((a: any) => a.ecosystem_specific?.imports ?? [{}]);
  const os = uses.length && uses.every((x) => x.goos?.length) ? [...new Set<string>(uses.flatMap((x) => x.goos))] : undefined;
  // the same bug in GitHub's database, which rates what others leave unrated
  const ghsa = sev === "unknown" && cves.length === 1 ? (v.aliases ?? []).find((x: string) => x.startsWith("GHSA-")) : undefined;
  return { m: v.modified, c: cves.length ? cves : [v.id], s: sev, f: fixed, ...(ghsa ? { a: ghsa } : {}), ...(skip ? { skip } : {}), ...(os ? { os } : {}) };
}

/** Severity from the official CVE record, including the score CISA adds to it. */
export function cveRecordSeverity(d: any): CveSeverity {
  const all = [d?.containers?.cna, ...(d?.containers?.adp ?? [])].flatMap((c: any) => c?.metrics ?? []);
  for (const k of ["cvssV3_1", "cvssV3_0", "cvssV4_0"]) for (const m of all) {
    const s = SEV[String(m[k]?.baseSeverity ?? "").toLowerCase()];
    if (s) return s;
  }
  return "unknown";
}

async function findSeverity(cve: string, ghsa?: string): Promise<CveSeverity> {
  const [, year, n] = cve.split("-");
  const sources = [
    ...[cve, ghsa].filter(Boolean).map((id) => () => api(`${API}/vulns/${id}`).then((v) => reduceVuln(v).s)),
    () => api(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${year}/${n.slice(0, -3)}xxx/${cve}.json`).then(cveRecordSeverity),
  ];
  for (const get of sources) {
    const s = await get().catch(() => "unknown" as const);
    if (s !== "unknown") return s;
  }
  return "unknown";
}

/** Several branches can have their own fix: take the nearest one above the installed version. */
export function nearestFix(installed: string, fixes: string[] | undefined): string | null {
  const up = (fixes ?? []).filter((f) => compareLoose(f, installed) > 0).sort(compareLoose);
  return up[0] ?? fixes?.at(-1) ?? null;
}

const targetEcos = (t: Target) => (t.eco ? [t.eco] : ecosystems(t.host!) ?? []);
const targetQueries = (t: Target, p: Package): Query[] =>
  t.eco ? [{ eco: t.eco, name: p.name, version: p.version }] : queriesFor(t.host!, p);

export async function osvLookup(targets: Target[], dataDir: string) {
  const errors: string[] = [];
  const queries = new Map<string, Query>();
  for (const t of targets) for (const p of t.packages) for (const q of targetQueries(t, p)) queries.set(qkey(q), q);

  // 1. which advisories affect each package version
  const hits = new Map<string, { id: string; modified: string }[]>();
  const failed = new Set<string>();
  const byEco = Map.groupBy(queries.values(), (q) => q.eco); // one bad ecosystem must not fail the rest
  for (const [eco, list] of byEco) {
    const todo: Query[][] = [];
    for (let i = 0; i < list.length; i += BATCH) todo.push(list.slice(i, i + BATCH));
    let splits = 0;
    while (todo.length) {
      const part = todo.shift()!;
      let batch: (Query & { token?: string })[] = part;
      try {
        while (batch.length) {
          const { results } = await api(`${API}/querybatch`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ queries: batch.map((q) => ({ package: { name: q.name, ecosystem: q.eco }, version: q.version, ...(q.token ? { page_token: q.token } : {}) })) }),
          });
          const next: typeof batch = [];
          batch.forEach((q, j) => {
            const r = results?.[j];
            if (r?.vulns) hits.set(qkey(q), [...(hits.get(qkey(q)) ?? []), ...r.vulns]);
            if (r?.next_page_token) next.push({ ...q, token: r.next_page_token });
          });
          batch = next;
        }
      } catch (e: any) {
        // OSV rejects a whole batch for one entry it can't parse. Names and
        // versions of application packages can be anything, so narrow it down.
        if (e.fatal && splits < 60) {
          splits++;
          if (part.length > 1) todo.unshift(part.slice(0, part.length >> 1), part.slice(part.length >> 1));
          continue;
        }
        failed.add(eco);
        errors.push(`${eco}: ${e.message}`);
        break;
      }
    }
  }

  // 2. details of advisories that are new or changed since the last sync
  const file = path.join(dataDir, "osv-cache-4.json");
  const old: Record<string, Rec> = await readFile(file, "utf-8").then(JSON.parse).catch(() => ({}));
  const wanted = new Map([...hits.values()].flat().map((v) => [v.id, v.modified]));
  const recs: Record<string, Rec> = {};
  let missing = 0;
  await pool([...wanted], PARALLEL, async ([id, modified]) => {
    if (old[id]?.m === modified) { recs[id] = old[id]; return; }
    try {
      recs[id] = { ...reduceVuln(await api(`${API}/vulns/${encodeURIComponent(id)}`)), m: modified };
    } catch {
      missing++;
      if (old[id]) recs[id] = old[id];
    }
  });
  if (missing) errors.push(`${missing} advisory detail(s) could not be downloaded; those CVEs show severity "unknown"`);

  // 3. some advisories carry no severity: look the CVE up elsewhere, and
  // ask again after a day if nobody has rated it yet
  const bare = new Map<string, string | undefined>();
  for (const r of Object.values(recs)) if (r.s === "unknown" && !r.skip) for (const c of r.c) if (c.startsWith("CVE-")) bare.set(c, r.a ?? bare.get(c));
  await pool([...bare], PARALLEL, async ([cve, ghsa]) => {
    const k = `severity ${cve}`;
    const known = old[k];
    recs[k] = known && (known.s !== "unknown" || Date.now() - Date.parse(known.m) < 86_400_000)
      ? known : { m: new Date().toISOString(), c: [], s: await findSeverity(cve, ghsa), f: {} };
  });
  await mkdir(dataDir, { recursive: true });
  await writeFile(`${file}.tmp`, JSON.stringify(recs));
  await rename(`${file}.tmp`, file);
  await rm(path.join(dataDir, "osv-cache-3.json"), { force: true }); // of 0.6.1 and older

  const matches = new Map<string, CveRaw[]>();
  const failedTargets = new Set<string>();
  for (const h of targets) {
    if (targetEcos(h).some((e) => failed.has(e))) { failedTargets.add(h.id); continue; }
    const out = new Map<string, CveRaw>();
    for (const p of h.packages) {
      for (const q of targetQueries(h, p)) {
        for (const { id } of hits.get(qkey(q)) ?? []) {
          const r = recs[id];
          if (r?.skip || (r?.os && h.goos && !r.os.includes(h.goos))) continue;
          const pkg = h.eco ? p.name : q.name === "linux" ? "linux" : p.source || p.name;
          for (const cve of r?.c ?? [id]) {
            const k = `${cve}|${pkg}`;
            const prev = out.get(k);
            const sev = r && r.s !== "unknown" ? r.s : recs[`severity ${cve}`]?.s ?? "unknown";
            const fixed = nearestFix(q.version, r?.f[`${q.eco}|${q.name}`]) ?? prev?.fixed_version ?? null;
            if (prev && (prev.severity !== "unknown" || sev === "unknown")) { prev.fixed_version ??= fixed; continue; }
            out.set(k, { cve_id: cve, package: pkg, installed_version: p.version.replace(/^0:/, ""), fixed_version: fixed?.replace(/^0:/, "") ?? null, severity: sev, source: "osv", location: h.location });
          }
        }
      }
    }
    matches.set(h.id, [...out.values()]);
  }
  return { matches, failedTargets, errors };
}
