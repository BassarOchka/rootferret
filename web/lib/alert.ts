// The text of alerts. Built from marked parts, so that every channel can
// escape and format it in its own way.
import { compareLoose } from "./cve/version.ts";
import type { CveMatch, CveSeverity, Finding, Severity } from "./types.ts";

export type Part = string | { b: string } | { c: string } | { href: string; text: string };
export type Line = Part[];
export interface Alert { severity: Severity; headline: string; lines: Line[]; tab?: string }

const SHOWN = 5;
const ORDER: CveSeverity[] = ["critical", "high", "medium", "low", "unknown"];
const n = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

/** "/home/me/.minecraft/libraries/org/x/2.15.0" becomes "/home/me/.minecraft/…/2.15.0". */
export function shortPlace(place: string): string {
  if (!place) return "system package";
  const at = place.search(/(^|: )\//);
  if (at < 0) return place.slice(0, 80);
  const start = place.indexOf("/", at);
  const parts = place.slice(start).split("/");
  const path = parts.length > 6 ? [...parts.slice(0, 4), "…", parts.at(-1)].join("/") : parts.join("/");
  return (place.slice(0, start) + path).slice(0, 160);
}

// Maven names are "group:artifact"; the artifact is what people know.
const shortName = (p: string) => (/^[\w.-]+:[\w.-]+$/.test(p) ? p.split(":")[1] : p);
const list = (xs: string[], max: number) => xs.slice(0, max).join(", ") + (xs.length > max ? ` and ${xs.length - max} more` : "");

export function cveSummary(fresh: CveMatch[]) {
  const ids = new Map<string, { kev: boolean; severity: CveSeverity }>();
  for (const c of fresh) {
    const o = ids.get(c.cve_id);
    ids.set(c.cve_id, { kev: c.kev || !!o?.kev, severity: o && ORDER.indexOf(o.severity) < ORDER.indexOf(c.severity) ? o.severity : c.severity });
  }
  const all = [...ids.values()];
  const kev = all.filter((x) => x.kev).length;
  const counts = [
    ...(kev ? [`${kev} exploited in attacks`] : []),
    ...ORDER.map((s) => [all.filter((x) => x.severity === s).length, s] as const).filter(([k]) => k).map(([k, s]) => `${k} ${s}`),
  ].join(", ");
  // One entry per package: that is what gets updated.
  const groups = [...Map.groupBy(fresh, (c) => c.package)].map(([name, cs]) => {
    const kevs = cs.filter((c) => c.kev);
    const worst = kevs.length ? kevs : cs;
    const uniq = (xs: string[]) => [...new Set(xs)];
    return {
      name: shortName(name), kev: kevs.length > 0, rank: Math.min(...cs.map((c) => ORDER.indexOf(c.severity))), size: cs.length,
      cves: uniq([...worst].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)).map((c) => c.cve_id)),
      total: uniq(cs.map((c) => c.cve_id)).length,
      installed: uniq(worst.map((c) => c.installed_version)),
      fix: worst.map((c) => c.fixed_version).filter((v): v is string => !!v).sort(compareLoose).at(-1),
      places: uniq(worst.map((c) => shortPlace(c.location))),
    };
  }).sort((a, b) => Number(b.kev) - Number(a.kev) || a.rank - b.rank || b.size - a.size);
  return { total: ids.size, kev, counts, groups };
}

export function cveAlert(fresh: CveMatch[]): Alert & { event: string } {
  const s = cveSummary(fresh);
  const lines: Line[] = [[s.counts]];
  const entry = (g: (typeof s.groups)[number]) => {
    lines.push([], [{ b: g.name }, ` ${list(g.installed, 2)}${g.fix ? `, update to ${g.fix}` : ", no fix yet"}`]);
    lines.push([list(g.cves, 3) + (g.total > g.cves.length ? `, and ${g.total - g.cves.length} not known to be exploited` : "")]);
    lines.push([{ c: g.places[0] }, g.places.length > 1 ? ` and ${n(g.places.length - 1, "more place")}` : ""]);
  };
  const top = s.groups.slice(0, SHOWN);
  const hot = top.filter((g) => g.kev);
  const rest = top.filter((g) => !g.kev);
  if (hot.length) { lines.push([], [{ b: "Exploited in attacks, fix first" }]); hot.forEach(entry); }
  if (rest.length) { if (hot.length) lines.push([], [{ b: "Also serious" }]); rest.forEach(entry); }
  if (s.groups.length > SHOWN) lines.push([], [`And ${n(s.groups.length - SHOWN, "more package")}.`]);
  const headline = `${n(s.total, "CVE")} need${s.total === 1 ? "s" : ""} attention`;
  return {
    severity: s.kev || fresh.some((c) => c.severity === "critical") ? "crit" : "warn", headline, lines, tab: "cves",
    event: `${headline}: ${s.counts}. Update first: ${s.groups.slice(0, 3).map((g) => `${g.name} (${list(g.cves, 2)})`).join(", ")}`,
  };
}

/** Everything one report brought, in one message. */
export function reportAlert(findings: { f: Finding; fresh: string[] }[], other: string[]): Alert {
  const lines: Line[] = [];
  for (const { f, fresh } of findings.slice(0, 10)) {
    if (lines.length) lines.push([]);
    lines.push([{ b: f.detail.slice(0, 300) }]);
    for (const p of fresh.slice(0, SHOWN)) lines.push([{ c: p.slice(0, 200) }]);
    if (fresh.length > SHOWN) lines.push([`and ${fresh.length - SHOWN} more`]);
  }
  if (findings.length > 10) lines.push([], [`And ${n(findings.length - 10, "more finding")}.`]);
  for (const t of other) { if (lines.length) lines.push([]); lines.push([t.slice(0, 1500)]); }
  const headline = [...(findings.length ? [n(findings.length, "critical finding")] : []), ...(other.length ? [n(other.length, "change") + " on the server"] : [])].join(", ");
  return { severity: findings.length ? "crit" : "warn", headline, lines };
}

export const plainAlert = (severity: Severity, headline: string, text = ""): Alert => ({ severity, headline, lines: text ? [[text]] : [] });

interface Style { esc: (s: string) => string; b: (s: string) => string; c: (s: string) => string; a: (href: string, text: string) => string }
const html = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
// Alerts quote file names and log lines, which must not turn into markup, links or @channel.
export const STYLES: Record<"plain" | "telegram" | "slack", Style> = {
  plain: { esc: (s) => s, b: (s) => s, c: (s) => s, a: (href, text) => `${text}: ${href}` },
  telegram: { esc: html, b: (s) => `<b>${s}</b>`, c: (s) => `<code>${s}</code>`, a: (href, text) => `<a href="${href.replace(/"/g, "&quot;")}">${text}</a>` },
  slack: { esc: html, b: (s) => `*${s.replace(/\*/g, "")}*`, c: (s) => `\`${s.replace(/`/g, "'")}\``, a: (href, text) => `<${href}|${text}>` },
};

/** Whole lines only: a cut in the middle of a tag would make Telegram refuse the message. */
export function render(lines: Line[], st: Style, max = 3800, last?: Line): string {
  const one = (l: Line) => l.map((p) => typeof p === "string" ? st.esc(p) : "b" in p ? st.b(st.esc(p.b)) : "c" in p ? st.c(st.esc(p.c)) : st.a(st.esc(p.href), st.esc(p.text))).join("").replace(/[\r\n]+/g, " ");
  const end = last ? `\n\n${one(last)}` : "";
  const out: string[] = [];
  let size = end.length;
  for (const l of lines) {
    const t = one(l);
    if (size + t.length + 1 > max) { out.push("…"); break; }
    size += t.length + 1;
    out.push(t);
  }
  return out.join("\n") + end;
}
