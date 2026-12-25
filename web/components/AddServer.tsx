"use client";
import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { call } from "@/lib/util";
import { CopyLine, ErrorText, Field } from "./ui";

export type PolicyName = { id: string; name: string };

export function ServerFields({ name = "", environment = "", project = "", policy = "auto", projects, policies }: { name?: string; environment?: string; project?: string; policy?: string; projects: string[]; policies: PolicyName[] }) {
  return (
    <>
      <Field label="Name" hint="Leave empty to use the machine's hostname."><input name="name" defaultValue={name} className="field" placeholder="db-primary" /></Field>
      <Field label="Environment">
        <select name="environment" defaultValue={environment} className="field">
          <option value="">Not set</option><option value="prod">Production</option><option value="staging">Pre-production</option><option value="dev">Development</option>
        </select>
      </Field>
      <Field label="Folder / project">
        <input name="project" defaultValue={project} className="field" placeholder="payments" list="projects" />
        <datalist id="projects">{projects.map((p) => <option key={p} value={p} />)}</datalist>
      </Field>
      <Field label="Policy" hint="What the agent checks on this server. The default looks at what is installed and picks by itself.">
        <select name="policy_id" defaultValue={policy} className="field">{policies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
      </Field>
    </>
  );
}

export function AddServer({ projects, policies }: { projects: string[]; policies: PolicyName[] }) {
  const router = useRouter();
  const dlg = useRef<HTMLDialogElement>(null);
  const [made, setMade] = useState<{ token: string } | null>(null);
  const [os, setOs] = useState<"linux" | "windows">("linux");
  const [err, setErr] = useState("");
  const url = typeof location === "undefined" ? "" : location.origin;
  const local = /\/\/(localhost|127\.)/.test(url);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    try {
      setMade(await call("/api/servers", "POST", Object.fromEntries(new FormData(e.currentTarget))));
      router.refresh();
    } catch (x: any) { setErr(x.message); }
  }
  return (
    <>
      <button className="btn btn-primary" onClick={() => { setMade(null); setErr(""); dlg.current?.showModal(); }}>Add server</button>
      <dialog ref={dlg} className="w-full max-w-lg rounded-md border border-line bg-surface p-5 text-ink backdrop:bg-black/40 dark:border-line-dark dark:bg-surface-dark dark:text-ink-dark">
        {!made ? (
          <form onSubmit={submit}>
            <h2 className="mb-4 font-medium">Add server</h2>
            <ServerFields projects={projects} policies={policies} />
            <ErrorText>{err}</ErrorText>
            <div className="mt-2 flex justify-end gap-2">
              <button type="button" className="btn" onClick={() => dlg.current?.close()}>Cancel</button>
              <button className="btn btn-primary">Create</button>
            </div>
          </form>
        ) : (
          <div>
            <h2 className="mb-3 font-medium">Install the agent</h2>
            <div className="mb-3 flex gap-1" role="tablist">
              {(["linux", "windows"] as const).map((o) => (
                <button key={o} role="tab" aria-selected={os === o} onClick={() => setOs(o)} className={`btn ${os === o ? "border-accent text-accent dark:border-accent" : ""}`}>{o === "linux" ? "Linux" : "Windows"}</button>
              ))}
            </div>
            <p className="hint mb-2">Unpack the agent archive on the server and run this inside it{os === "windows" ? ", in PowerShell opened as Administrator" : ""}. The token is shown only now.</p>
            <CopyLine text={os === "linux" ? `sudo ./install.sh ${url} ${made.token}` : `powershell -ExecutionPolicy Bypass -File .\\install.ps1 -ServerUrl ${url} -Token ${made.token}`} />
            {local && <p className="mt-2 text-xs text-warn-ink dark:text-warn-ink-dark">This address only works on this machine. For any other server, replace localhost with this machine&apos;s IP or domain.</p>}
            <div className="mt-4 flex justify-end"><button className="btn btn-primary" onClick={() => dlg.current?.close()}>Done</button></div>
          </div>
        )}
      </dialog>
    </>
  );
}
