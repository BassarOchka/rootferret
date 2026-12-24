// Windows: Microsoft publishes one CVRF document a month. Updates are
// cumulative, so a host is exposed to a CVE when its build revision is lower
// than the FixedBuild of that product line.
import { mkdir, readFile, writeFile } from "fs/promises";
import path from "path";
import type { CveRaw, CveSeverity, HostFacts } from "../types.ts";

const MONTHS = 12;
const NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** hot: a hotpatch. It has its own build number, lower than the regular
 *  update of the same month, although it fixes the same CVEs. */
export interface WinFix { cve: string; kb: string; build: string; server: boolean; sev: CveSeverity; hot?: boolean }

export function monthIds(now: Date, n = MONTHS): string[] {
  return Array.from({ length: n }, (_, i) => {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    return `${d.getUTCFullYear()}-${NAMES[d.getUTCMonth()]}`;
  });
}

const SEV: Record<string, CveSeverity> = { critical: "critical", important: "high", moderate: "medium", low: "low" };

export function reduceCvrf(doc: any): WinFix[] {
  const names = new Map<string, string>((doc.ProductTree?.FullProductName ?? []).map((p: any) => [String(p.ProductID), String(p.Value)]));
  const out = new Map<string, WinFix>();
  for (const v of doc.Vulnerability ?? []) {
    for (const r of v.Remediations ?? []) {
      if (r.Type !== 2) continue; // 2 = vendor fix
      const hot = /hotpatch/i.test(r.SubType ?? "");
      const build = String(r.FixedBuild ?? "");
      if (!/^\d+\.\d+\.\d{4,5}\.\d+$/.test(build)) continue;
      for (const pid of (r.ProductID ?? []).map(String)) {
        const name = names.get(pid) ?? "";
        if (!name.startsWith("Windows")) continue;
        const t = (v.Threats ?? []).find((x: any) => x.Type === 3 && (x.ProductID ?? []).map(String).includes(pid));
        const f: WinFix = {
          cve: v.CVE, kb: String(r.Description?.Value ?? ""), build,
          server: name.includes("Server"), sev: SEV[String(t?.Description?.Value ?? "").toLowerCase()] ?? "unknown",
          ...(hot ? { hot } : {}),
        };
        out.set(`${f.cve}|${f.build}|${f.server}`, f);
      }
    }
  }
  return [...out.values()];
}

export function matchWindows(fixes: WinFix[], h: HostFacts): CveRaw[] {
  const m = h.os_version.match(/^(\d+\.\d+\.\d+)\.(\d+)$/);
  if (!m) return [];
  const isServer = /server/i.test(h.pretty_name);
  const rev = (b: string) => Number(b.slice(b.lastIndexOf(".") + 1));
  const mine = fixes.filter((f) => f.server === isServer && f.build.slice(0, f.build.lastIndexOf(".")) === m[1]);
  const have = Number(m[2]);
  // A host is on the hotpatch track only if its build IS a hotpatch build.
  const onHotpatch = mine.some((f) => f.hot && rev(f.build) === have);
  const hotFixed = new Set(onHotpatch ? mine.filter((f) => f.hot && have >= rev(f.build)).map((f) => f.cve) : []);
  const out = new Map<string, CveRaw>();
  for (const f of mine) {
    if (f.hot || have >= rev(f.build) || hotFixed.has(f.cve)) continue;
    if (out.has(f.cve)) continue;
    out.set(f.cve, {
      cve_id: f.cve, package: "Windows", installed_version: h.os_version,
      fixed_version: `${f.build}${/^\d+$/.test(f.kb) ? ` (KB${f.kb})` : ""}`, severity: f.sev, source: "msrc", location: "",
    });
  }
  return [...out.values()];
}

export async function fetchWindowsFixes(dataDir: string, now = new Date()): Promise<{ fixes: WinFix[]; errors: string[] }> {
  const file = path.join(dataDir, "msrc-cache.json");
  const cache: Record<string, { at: number; fixes: WinFix[] }> = await readFile(file, "utf-8").then(JSON.parse).catch(() => ({}));
  const errors: string[] = [];
  const keep: typeof cache = {};
  for (const [i, id] of monthIds(now).entries()) {
    const maxAge = i < 2 ? 5 * 3600_000 : 14 * 86400_000; // older months rarely change
    if (cache[id] && now.getTime() - cache[id].at < maxAge) { keep[id] = cache[id]; continue; }
    try {
      const res = await fetch(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${id}`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(120_000) });
      if (res.status === 404 && i === 0) continue; // this month's document isn't out yet
      if (!res.ok) throw new Error(`status ${res.status}`);
      keep[id] = { at: now.getTime(), fixes: reduceCvrf(await res.json()) };
    } catch (e: any) {
      if (cache[id]) keep[id] = cache[id];
      errors.push(`Microsoft ${id}: ${e.message}`);
    }
  }
  await mkdir(dataDir, { recursive: true });
  await writeFile(file, JSON.stringify(keep));
  return { fixes: Object.values(keep).flatMap((k) => k.fixes), errors };
}
