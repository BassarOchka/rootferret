import type { CveRaw, CveSeverity, Package } from "../types.ts";
import { compareArchVersions } from "./version.ts";

// https://security.archlinux.org: a flat array of advisory groups.
export interface ArchGroup {
  packages?: string[];
  status?: string; // Vulnerable | Testing | Fixed | Not affected | Unknown
  severity?: string;
  affected?: string;
  fixed?: string | null;
  issues?: string[];
}

export async function fetchArch(): Promise<ArchGroup[]> {
  const res = await fetch("https://security.archlinux.org/json", { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`Arch security tracker returned ${res.status}`);
  const data = await res.json();
  if (!Array.isArray(data)) throw new Error("Arch security tracker returned an unexpected format");
  return data;
}

export function matchArch(groups: ArchGroup[], packages: Package[]): CveRaw[] {
  const installed = new Map(packages.map((p) => [p.name, p.version]));
  const out: CveRaw[] = [];
  for (const g of groups) {
    const open = g.status === "Vulnerable";
    if (!open && !((g.status === "Fixed" || g.status === "Testing") && g.fixed)) continue;
    for (const name of g.packages ?? []) {
      const version = installed.get(name);
      if (!version || (!open && compareArchVersions(version, g.fixed!) >= 0)) continue;
      const sev = (g.severity ?? "").toLowerCase();
      for (const cve of g.issues ?? []) {
        out.push({
          cve_id: cve, package: name, installed_version: version, fixed_version: g.fixed ?? null,
          severity: (["critical", "high", "medium", "low"].includes(sev) ? sev : "unknown") as CveSeverity, source: "arch", location: "",
        });
      }
    }
  }
  return out;
}
