"use client";
import { useState, type ReactNode } from "react";
import type { CveSeverity, Environment, Severity } from "@/lib/types";
import { copy } from "@/lib/util";

const DOT: Record<Severity, string> = { info: "bg-ok", warn: "bg-warn", crit: "bg-crit" };
const WORD: Record<Severity, string> = { info: "ok", warn: "review", crit: "alert" };

export function Status({ s, text }: { s: Severity; text?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs">
      <span className={`h-2 w-2 shrink-0 rounded-full ${DOT[s]}`} aria-hidden />
      {text ?? WORD[s]}
    </span>
  );
}

const SEV: Record<CveSeverity, string> = {
  critical: "border-crit bg-crit text-white",
  high: "border-crit/50 text-crit dark:text-crit-dark",
  medium: "border-warn/60 text-warn-ink dark:text-warn-ink-dark",
  low: "border-line text-muted dark:border-line-dark dark:text-muted-dark",
  unknown: "border-dashed border-line text-muted dark:border-line-dark dark:text-muted-dark",
};

export const SevBadge = ({ s }: { s: CveSeverity }) => (
  <span className={`inline-block rounded-sm border px-1.5 py-0.5 font-mono text-xs leading-none ${SEV[s]}`}>{s}</span>
);

export const EnvBadge = ({ e }: { e: Environment }) =>
  e ? <span className={`rounded-sm border px-1.5 py-0.5 text-xs leading-none ${e === "prod" ? "border-accent text-accent" : "border-line text-muted dark:border-line-dark dark:text-muted-dark"}`}>{e}</span> : null;

export function CopyLine({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="flex items-start gap-3 rounded-sm bg-line/40 px-2.5 py-1.5 dark:bg-line-dark/50">
      <code className="min-w-0 flex-1 break-all font-mono text-xs">{text}</code>
      <button className="shrink-0 text-xs text-accent" onClick={() => copy(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); })}>
        {done ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="mb-3 block">
      <span className="label">{label}</span>
      {children}
      {hint && <span className="hint mt-1 block">{hint}</span>}
    </label>
  );
}

export const ErrorText = ({ children }: { children: ReactNode }) =>
  children ? <p role="alert" className="text-sm text-crit dark:text-crit-dark">{children}</p> : null;
