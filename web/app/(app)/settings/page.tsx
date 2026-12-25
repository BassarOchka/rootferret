import { OldFile } from "@/components/OldFile";
import { SettingsForm } from "@/components/SettingsForm";
import { Users } from "@/components/Users";
import { pageSession } from "@/lib/auth";
import { oldFileExists, readDb } from "@/lib/db";
import { maskSettings, unreadable } from "@/lib/settings";

export default async function Page() {
  const me = await pageSession(true);
  const db = await readDb();
  const lost = unreadable(db.settings);
  return (
    <>
      <h1 className="mb-5 text-lg font-medium">Settings</h1>
      {oldFileExists() && <OldFile />}
      {lost.length > 0 && <p role="alert" className="mb-4 rounded-md border border-line p-4 text-sm text-crit dark:border-line-dark dark:text-crit-dark">These saved credentials can&apos;t be decrypted: {lost.join(", ")}. The key file is missing or was replaced. Restore it, or enter them again.</p>}
      <SettingsForm initial={maskSettings(db.settings)} />
      <Users list={db.users.map(({ username, role }) => ({ username, role }))} me={me.username} />
    </>
  );
}
