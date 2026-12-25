"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";

export function ServerPicker({ list, value }: { list: { id: string; name: string }[]; value: string }) {
  const router = useRouter();
  return (
    <div className="mb-5 flex flex-wrap items-center gap-3">
      <select aria-label="Server" className="field max-w-xs" value={value} onChange={(e) => router.push(`/analyst?server=${e.target.value}`)}>
        <option value="" disabled>Choose a server</option>
        {list.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
      </select>
      {value && <Link href={`/servers/${value}`} className="text-sm text-accent hover:underline">Open its page</Link>}
    </div>
  );
}
