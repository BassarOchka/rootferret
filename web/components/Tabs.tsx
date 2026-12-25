import Link from "next/link";

export interface Tab { id: string; label: string; count?: string; bad?: boolean }

/** Tabs are part of the address, so they can be linked to and survive a reload. */
export function Tabs({ base, list, on }: { base: string; list: Tab[]; on: string }) {
  return (
    <nav aria-label="Sections of this server" className="mb-6 flex overflow-x-auto border-b border-line dark:border-line-dark">
      {list.map((t, i) => (
        <Link key={t.id} href={i ? `${base}?tab=${t.id}` : base} scroll={false} aria-current={t.id === on ? "page" : undefined}
          className={`-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm ${t.id === on ? "border-accent font-medium" : "border-transparent text-muted hover:text-ink dark:text-muted-dark dark:hover:text-ink-dark"}`}>
          {t.label}{t.count && <span className={`ml-1.5 text-xs font-normal ${t.bad ? "text-crit dark:text-crit-dark" : "text-muted dark:text-muted-dark"}`}>{t.count}</span>}
        </Link>
      ))}
    </nav>
  );
}
