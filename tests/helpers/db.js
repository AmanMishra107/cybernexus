// Node 20 & 24 compatible in-memory database helper for automated tests.
import { sqlite, pgliteAdapter } from "../../server/store.js";

export async function openTestDb() {
  try {
    const { DatabaseSync } = await import("node:sqlite");
    return sqlite(new DatabaseSync(":memory:"));
  } catch (err) {
    if (err?.code === "ERR_UNKNOWN_BUILTIN_MODULE" || err?.code === "ERR_MODULE_NOT_FOUND") {
      return pgliteAdapter();
    }
    throw err;
  }
}
