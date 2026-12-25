// Writes a consistent copy of the database to standard output, while the
// dashboard keeps running:
//   docker compose exec -T dashboard node backup.mjs > rootferret-backup.db
import { createReadStream, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { pipeline } from "node:stream/promises";

const dir = mkdtempSync(path.join(tmpdir(), "backup-"));
try {
  const copy = path.join(dir, "copy.db");
  const db = new DatabaseSync(path.join(process.env.ROOTFERRET_DATA_DIR ?? "data", "rootferret.db"), { readOnly: true });
  db.prepare("VACUUM INTO ?").run(copy);
  db.close();
  await pipeline(createReadStream(copy), process.stdout);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
