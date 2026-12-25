import type { Server } from "@/lib/types";
import { timeAgo } from "@/lib/util";

export function Apps({ server: s }: { server: Server }) {
  const { apps: all, apps_at } = s.last_report!;
  const apps = all.filter((a) => a.ecosystem !== "incomplete"); // the Checks tab shows those
  if (!apps_at) return <p className="text-sm">Nothing yet: this list appears after the first full scan.</p>;
  const open = (loc: string) => s.cves.filter((c) => c.location === loc && c.ack_status === "open").length;
  return (
    <section className="mb-8">
      <h2 className="mb-1 text-sm font-medium">Applications, containers and images <span className="hint">({apps.length})</span></h2>
      <p className="hint mb-2">Software outside the package manager, found {timeAgo(apps_at)}. For images that are stored but not running, only critical and high CVEs are kept, and they don&apos;t count as open on the Servers page.</p>
      {apps.length > 0 && (
        <div className="max-h-[70vh] overflow-auto" tabIndex={0}>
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
