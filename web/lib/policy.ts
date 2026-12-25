import type { Mode, ModuleId, Policy, Server } from "./types";

export const MODULES: { id: ModuleId; label: string; help: string }[] = [
  { id: "system", label: "Rootkits and access", help: "Hidden processes, rootkit traces, extra root accounts, SSH settings" },
  { id: "config", label: "Config changes", help: "An event when passwd, sshd_config and similar files change" },
  { id: "web_logs", label: "Web logs", help: "SQL injection attempts in nginx, Apache, Caddy and IIS logs" },
  { id: "webshells", label: "Webshells", help: "Scripts in web roots that run whatever a request tells them" },
  { id: "apps", label: "Applications", help: "npm, PyPI, Go, Java, PHP, Ruby, Rust and .NET dependencies" },
  { id: "containers", label: "Running containers", help: "OS packages and applications inside them" },
  { id: "images", label: "Stored images", help: "Docker and Podman images that are not running" },
  { id: "antivirus", label: "Antivirus", help: "ClamAV on Linux, Defender on Windows" },
];
export const MODES: Mode[] = ["auto", "on", "off"];
export const DEFAULT_POLICY = "auto";

const make = (id: string, name: string, scan_hours: number, set: Partial<Record<ModuleId, Mode>> = {}): Policy => ({
  id, name, scan_hours, modules: Object.fromEntries(MODULES.map((m) => [m.id, set[m.id] ?? "auto"])) as Record<ModuleId, Mode>,
});

export const defaultPolicies = (): Policy[] => [
  make(DEFAULT_POLICY, "Detect automatically", 24),
  make("web", "Web server", 24, { web_logs: "on", webshells: "on", apps: "on", images: "off" }),
  make("database", "Database", 24, { web_logs: "off", webshells: "off", apps: "off", containers: "off", images: "off" }),
  make("docker", "Docker host", 24, { containers: "on", images: "on", web_logs: "off", webshells: "off" }),
];

/** null: the name is missing. Anything unknown is dropped. */
export function cleanPolicy(id: string, b: any): Policy | null {
  const name = String(b?.name ?? "").trim().slice(0, 60);
  const hours = Number(b?.scan_hours);
  if (!name) return null;
  const modules = Object.fromEntries(MODULES.map((m) => [m.id, MODES.includes(b?.modules?.[m.id]) ? b.modules[m.id] : "auto"])) as Record<ModuleId, Mode>;
  return { id, name, modules, scan_hours: Number.isInteger(hours) && hours >= 0 && hours <= 720 ? hours : 24 };
}

export const policyOf = (policies: Policy[], s: Pick<Server, "policy_id">): Policy =>
  policies.find((p) => p.id === s.policy_id) ?? policies.find((p) => p.id === DEFAULT_POLICY) ?? defaultPolicies()[0];

/** What the agent gets. */
export const forAgent = ({ name, modules, scan_hours }: Policy) => ({ name, modules, scan_hours });

/** Checks that a change of policy switches off. */
export function weakened(from: Policy, to: Policy): string[] {
  const out = MODULES.filter((m) => from.modules[m.id] !== "off" && to.modules[m.id] === "off").map((m) => m.label);
  if (from.scan_hours && !to.scan_hours) out.push("the daily scan");
  return out;
}
