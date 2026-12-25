"use client";
import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { call } from "@/lib/util";
import { type PolicyName, ServerFields } from "./AddServer";
import { ErrorText } from "./ui";

export function ServerActions(p: { id: string; name: string; environment: string; project: string; policy: string; projects: string[]; policies: PolicyName[]; scanRequested: boolean; scanning: boolean }) {
  const router = useRouter();
  const dlg = useRef<HTMLDialogElement>(null);
  const [err, setErr] = useState("");
  const [sure, setSure] = useState(false);
  const act = async (fn: () => Promise<unknown>) => { try { await fn(); setErr(""); return true; } catch (e: any) { setErr(e.message); return false; } };
  return (
    <>
      <div className="flex gap-2">
        <button className="btn" disabled={p.scanRequested || p.scanning} title="Checks applications, containers, images, webshells and viruses" onClick={() => act(() => call(`/api/servers/${p.id}/scan`, "POST")).then(() => router.refresh())}>
          {p.scanning ? "Scanning" : p.scanRequested ? "Scan requested" : "Scan now"}
        </button>
        <button className="btn" onClick={() => { setSure(false); dlg.current?.showModal(); }}>Edit</button>
      </div>
      <dialog ref={dlg} className="w-full max-w-md rounded-md border border-line bg-surface p-5 text-ink backdrop:bg-black/40 dark:border-line-dark dark:bg-surface-dark dark:text-ink-dark">
        <form onSubmit={async (e) => {
          e.preventDefault();
          if (await act(() => call(`/api/servers/${p.id}`, "PATCH", Object.fromEntries(new FormData(e.currentTarget))))) { dlg.current?.close(); router.refresh(); }
        }}>
          <h2 className="mb-4 font-medium">Edit server</h2>
          <ServerFields {...p} />
          <ErrorText>{err}</ErrorText>
          <div className="mt-2 flex gap-2">
            <button type="button" className="btn mr-auto text-crit dark:text-crit-dark" onClick={() => {
              if (!sure) return setSure(true);
              act(() => call(`/api/servers/${p.id}`, "DELETE")).then((ok) => { if (ok) location.href = "/"; });
            }}>{sure ? "Really remove, with its history?" : "Remove server"}</button>
            <button type="button" className="btn" onClick={() => dlg.current?.close()}>Cancel</button>
            <button className="btn btn-primary">Save</button>
          </div>
        </form>
      </dialog>
    </>
  );
}
