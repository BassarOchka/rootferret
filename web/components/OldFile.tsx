"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { call } from "@/lib/util";
import { ErrorText } from "./ui";

export function OldFile() {
  const router = useRouter();
  const [err, setErr] = useState("");
  return (
    <div className="mb-4 rounded-md border border-line p-4 text-sm dark:border-line-dark">
      <p className="mb-3">Your data was moved to the new database. The old file, <code>db.json.imported</code>, still holds your keys unencrypted. Delete it once you have checked that everything works.</p>
      <button className="btn" onClick={() => confirm("Delete the old database file? Going back to version 0.4 will need a backup.") && call("/api/settings/old-file", "DELETE").then(() => router.refresh(), (e) => setErr(e.message))}>Delete old file</button>
      <ErrorText>{err}</ErrorText>
    </div>
  );
}
