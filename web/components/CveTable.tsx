"use client";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { cveKey as key, CVE_SEVERITIES, isImage, type AckStatus, type CveCoverage, type CveMatch, type CveSeverity } from "@/lib/types";
import { call } from "@/lib/util";
import { ErrorText, SevBadge } from "./ui";

const PAGE = 100;

export function CveTable({ id, cves, coverage, os, admin }: { id: string; cves: CveMatch[]; coverage: CveCoverage; os: string; admin: boolean }) {
  const router = useRouter();
  const [status, setStatus] = useState<AckStatus>("open");
  const [sev, setSev] = useState<CveSeverity | "">("");
  const [kevOnly, setKevOnly] = useState(false);
  const [place, setPlace] = useState("*");
  const places = useMemo(() => [...new Set(cves.map((c) => c.location))].sort(), [cves]);
  const [q, setQ] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const images = places.some(isImage);
  const here = useMemo(() => cves.filter((c) => (place === "*" ? !isImage(c.location) : place === "images" ? isImage(c.location) : c.location === place.slice(1))), [cves, place]);
  const list = useMemo(() => here
    .filter((c) => c.ack_status === status && (!sev || c.severity === sev) && (!kevOnly || c.kev) && `${c.cve_id} ${c.package}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => Number(b.kev) - Number(a.kev) || CVE_SEVERITIES.indexOf(a.severity) - CVE_SEVERITIES.indexOf(b.severity) || Number(!a.fixed_version) - Number(!b.fixed_version) || b.cve_id.localeCompare(a.cve_id, undefined, { numeric: true })), [here, status, sev, q, kevOnly]);
  const shown = list.slice(0, limit);
  const picked = list.filter((c) => sel.has(key(c)));

  async function mark(s: AckStatus) {
    try {
      await call(`/api/servers/${id}/cves`, "POST", { items: picked.map(key), status: s, note });
      setSel(new Set()); setNote(""); setErr("");
      router.refresh();
    } catch (e: any) { setErr(e.message); }
  }
  const empty = {
    unsupported: `There is no CVE source for ${os} yet. This does not mean the server has no vulnerabilities.`,
    pending: "CVEs have not been checked yet. That starts by itself within a minute.",
    error: "The last CVE check failed. See the message on the Servers page.",
    covered: here.length ? "Nothing matches this filter." : "No known CVEs for the installed versions.",
  }[coverage];
  return (
    <section className="mb-8">
      <h2 className="mb-2 text-sm font-medium">CVEs</h2>
      {cves.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-2">
          <select aria-label="Status" className="field w-auto" value={status} onChange={(e) => { setStatus(e.target.value as AckStatus); setSel(new Set()); }}>
            {(["open", "acknowledged", "ignored"] as const).map((s) => <option key={s} value={s}>{s} ({here.filter((c) => c.ack_status === s).length})</option>)}
          </select>
          <select aria-label="Severity" className="field w-auto" value={sev} onChange={(e) => setSev(e.target.value as CveSeverity)}>
            <option value="">all severities</option>{CVE_SEVERITIES.map((s) => <option key={s}>{s}</option>)}
          </select>
          {places.length > 1 && (
            <select aria-label="Where" className="field w-auto max-w-72" value={place} onChange={(e) => { setPlace(e.target.value); setSel(new Set()); }}>
              <option value="*">everything that runs here</option>{images && <option value="images">stored images</option>}{places.map((p) => <option key={p} value={`=${p}`}>{p || "the server itself"}</option>)}
            </select>
          )}
          <input aria-label="Search" className="field w-56" placeholder="CVE or package" value={q} onChange={(e) => setQ(e.target.value)} />
          <label className="flex items-center gap-1.5 text-sm"><input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> exploited in attacks</label>
        </div>
      )}
      {admin && picked.length > 0 && (
        <div className="sticky top-0 z-10 mb-2 flex flex-wrap items-center gap-2 rounded-sm border border-accent bg-surface p-2 dark:bg-surface-dark">
          <span className="text-sm">{picked.length} selected</span>
          <input aria-label="Note" className="field min-w-48 flex-1" placeholder="Note: why (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
          {status !== "acknowledged" && <button className="btn" onClick={() => mark("acknowledged")}>Acknowledge</button>}
          {status !== "ignored" && <button className="btn" onClick={() => mark("ignored")}>Ignore</button>}
          {status !== "open" && <button className="btn" onClick={() => mark("open")}>Reopen</button>}
        </div>
      )}
      <ErrorText>{err}</ErrorText>
      {!list.length ? <p className="hint">{empty}</p> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] border-collapse text-xs">
            <thead><tr className="row">
              {admin && <th className="th w-6"><input type="checkbox" aria-label="Select all in this filter" checked={picked.length === list.length} onChange={(e) => setSel(new Set(e.target.checked ? list.map(key) : []))} /></th>}
              <th className="th">CVE</th><th className="th">Severity</th><th className="th">Package</th><th className="th">Installed</th><th className="th">Fixed in</th>
            </tr></thead>
            <tbody className="font-mono">
              {shown.map((c) => (
                <tr key={key(c)} className="row">
                  {admin && <td className="td"><input type="checkbox" aria-label={`Select ${c.cve_id}`} checked={sel.has(key(c))} onChange={(e) => { const n = new Set(sel); if (e.target.checked) n.add(key(c)); else n.delete(key(c)); setSel(n); }} /></td>}
                  <td className="td">
                    <a className="whitespace-nowrap hover:text-accent" target="_blank" rel="noreferrer" href={c.cve_id.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${c.cve_id}` : `https://osv.dev/vulnerability/${encodeURIComponent(c.cve_id)}`}>{c.cve_id}</a>
                    {c.ack_status !== "open" && <span className="hint block max-w-xs font-sans">{c.ack_by}{c.ack_note && `: ${c.ack_note}`}</span>}
                  </td>
                  <td className="td"><SevBadge s={c.severity} />{c.kev && <span title="On the CISA list of vulnerabilities used in real attacks" className="ml-1.5 inline-block rounded-sm bg-ink px-1.5 py-1 font-sans leading-none text-bg dark:bg-ink-dark dark:text-bg-dark">exploited</span>}</td>
                  <td className="td break-all">{c.package}{c.location && <span className="hint block font-sans">{c.location}</span>}</td>
                  <td className="td break-all">{c.installed_version}</td>
                  <td className="td break-all">{c.fixed_version ?? <span className="hint font-sans">no fix yet</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {list.length > limit && <button className="btn mt-2" onClick={() => setLimit(limit + PAGE * 5)}>Show more ({list.length - limit} left)</button>}
        </div>
      )}
    </section>
  );
}
