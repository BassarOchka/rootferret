"use client";
import { useRouter } from "next/navigation";
import { call } from "@/lib/util";

export function AckAll({ id }: { id?: string }) {
  const router = useRouter();
  return <button className="btn self-start px-2 py-1 text-xs" onClick={() => call("/api/events", "POST", id ? { ids: [id] } : { all: true }).then(() => router.refresh())}>{id ? "Acknowledge" : "Acknowledge all"}</button>;
}
