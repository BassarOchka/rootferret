import { isImage, type CveMatch, type CveSeverity, type Finding, type Severity } from "./types";

/** Without stored images: nothing runs from them. */
export function openCounts(cves: CveMatch[]): Record<CveSeverity, number> {
  const n = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const c of cves) if (c.ack_status === "open" && !isImage(c.location)) n[c.severity]++;
  return n;
}

export function worst(findings: Finding[]): Severity {
  return findings.some((f) => f.severity === "crit") ? "crit" : findings.some((f) => f.severity === "warn") ? "warn" : "info";
}

export function timeAgo(iso: string | null): string {
  if (!iso) return "never";
  const m = Math.round((Date.now() - Date.parse(iso)) / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  return m < 1440 ? `${Math.round(m / 60)}h ago` : `${Math.round(m / 1440)}d ago`;
}

export function uptime(s: number): string {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  return d ? `${d}d ${h}h` : `${h}h ${Math.floor((s % 3600) / 60)}m`;
}

/** Client-side JSON call that turns API errors into exceptions. */
export async function call<T = any>(url: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(url, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.endsWith("/login")) location.href = "/login";
  if (!res.ok) throw new Error(data.error ?? `request failed (${res.status})`);
  return data;
}

/** navigator.clipboard only exists on HTTPS and localhost. */
export async function copy(text: string) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text);
  const t = document.createElement("textarea");
  t.value = text;
  document.body.append(t);
  t.select();
  document.execCommand("copy");
  t.remove();
}
