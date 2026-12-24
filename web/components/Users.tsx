"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import type { Role } from "@/lib/types";
import { call } from "@/lib/util";
import { ErrorText, Field } from "./ui";

export function Users({ list, me }: { list: { username: string; role: Role }[]; me: string }) {
  const router = useRouter();
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");
  const run = async (fn: () => Promise<unknown>, done: string) => { try { await fn(); setErr(""); setOk(done); router.refresh(); } catch (e: any) { setOk(""); setErr(e.message); } };
  return (
    <section className="py-6 md:grid md:grid-cols-[16rem_1fr] md:gap-8">
      <div className="mb-3"><h2 className="text-sm font-medium">Local accounts</h2><p className="hint mt-1">Viewers see everything except settings and change nothing. To change a password, enter an existing name.</p></div>
      <div className="max-w-lg">
        <ul className="mb-4">{list.map((u) => (
          <li key={u.username} className="row flex items-center gap-3 py-2 text-sm"><span className="mr-auto break-all">{u.username}{u.username === me && " (you)"}</span><span className="hint">{u.role}</span>
            {u.username !== me && <button className="btn px-2 py-0.5 text-xs" onClick={() => confirm(`Remove ${u.username}?`) && run(() => call(`/api/users?username=${encodeURIComponent(u.username)}`, "DELETE"), "Removed")}>Remove</button>}
          </li>))}</ul>
        <form onSubmit={(e) => { e.preventDefault(); const f = e.currentTarget; run(() => call("/api/users", "POST", Object.fromEntries(new FormData(f))).then(() => f.reset()), "Saved"); }}>
          <Field label="Username"><input name="username" className="field" required autoComplete="off" /></Field>
          <Field label="Password (at least 10 characters)"><input name="password" type="password" minLength={10} className="field" required autoComplete="new-password" /></Field>
          <Field label="Role"><select name="role" className="field"><option value="viewer">viewer</option><option value="admin">admin</option></select></Field>
          <ErrorText>{err}</ErrorText>
          <button className="btn btn-primary">Add or update</button> {ok && <span role="status" className="text-sm">{ok}</span>}
        </form>
      </div>
    </section>
  );
}
