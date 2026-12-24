import type { Server } from "@/lib/types";
import { timeAgo } from "@/lib/util";

export function Apps({ server: s }: { server: Server }) {
  const { apps, apps_at } = s.last_report!;
  if (!apps_at) return null; // an agent older than 0.4, or the first scan is still running
  const open = (loc: string) => s.cves.filter((c) => c.location === loc && c.ack_status === "open").length;
  return (
    <section className="mb-8">
      <h2 className="mb-1 text-sm font-medium">Applications and containers <span className="hint">({apps.length})</span></h2>
      <p className="hint mb-2">Software outside the package manager, found {timeAgo(apps_at)}. Containers: running ones only.</p>
      {apps.length > 0 && (
        <div className="max-h-96 overflow-auto" tabIndex={0}>
          <table className="w-full min-w-[560px] border-collapse text-xs">
            <thead><tr className="row"><th className="th">Where</th><th className="th">Type</th><th className="th">Packages</th><th className="th">Open CVEs</th></tr></thead>
            <tbody>
              {apps.map((a, i) => (
                <tr key={i} className="row">
                  <td className="td break-all font-mono">{a.location}{a.note && <span className="hint block font-sans">{a.note}</span>}</td>
                  <td className="td whitespace-nowrap">{a.ecosystem === "os" ? a.host?.pretty_name || "OS packages" : a.ecosystem}</td>
                  <td className="td font-mono">{a.packages.length}</td>
                  <td className="td font-mono">{open(a.location) || <span className="hint">0</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
