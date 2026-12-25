"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { BRAND } from "@/lib/brand";
import { call } from "@/lib/util";
import { ThemeToggle } from "./ThemeToggle";

export function Nav({ username, admin, alerts }: { username: string; admin: boolean; alerts: number }) {
  const path = usePathname();
  const links = [["/", "Servers"], ["/events", "Events"], ...(admin ? [["/analyst", "AI analyst"], ["/policies", "Policies"], ["/settings", "Settings"]] : [])];
  return (
    <header className="border-b border-line dark:border-line-dark">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
        <Link href="/" className="flex items-center gap-2 text-sm font-semibold">
          <img src="/icon.svg" alt="" width={24} height={24} />
          {BRAND}
        </Link>
        <nav className="flex flex-wrap gap-1">
          {links.map(([href, label]) => {
            const on = href === "/" ? path === "/" || path.startsWith("/servers") : path.startsWith(href);
            return (
              <Link key={href} href={href} aria-current={on ? "page" : undefined}
                className={`rounded-sm px-2.5 py-1 text-sm ${on ? "bg-accent/10 text-accent" : "text-muted hover:text-ink dark:text-muted-dark dark:hover:text-ink-dark"}`}>
                {label}
                {href === "/events" && alerts > 0 && <span className="ml-1.5 rounded-full bg-crit px-1.5 text-xs text-white">{alerts > 99 ? "99+" : alerts}</span>}
              </Link>
            );
          })}
        </nav>
        <div className="ml-auto flex items-center gap-3 text-sm">
          <span className="hint max-w-40 truncate">{username}</span>
          <button className="hint hover:text-accent" onClick={() => call("/api/logout", "POST").then(() => { location.href = "/login"; })}>Sign out</button>
          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
