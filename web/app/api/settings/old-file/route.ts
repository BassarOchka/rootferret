import { guarded } from "@/lib/auth";
import { deleteOldFile } from "@/lib/db";

/** Removes the db.json left over from the import, which has unencrypted keys. */
export const DELETE = guarded("admin", async () => {
  deleteOldFile();
  return Response.json({ ok: true });
});
