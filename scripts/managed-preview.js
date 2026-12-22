// In-memory fixture for the managed design preview. The deployment never imports it.
export default function managed() {
  return {
    name: "managed-preview",
    apply: "serve",
    async configureServer(server) {
      const { DatabaseSync } = await import("node:sqlite");
      const { sqlite, migrate } = await import("../server/store.js");
      const { api, uid } = await import("../server/core.js");
      const db = sqlite(new DatabaseSync(":memory:"));
      await migrate(db);
      const m = { id: uid(), email: "analyst@example.test", role: "owner" };
      await db.batch([
        [
          "INSERT INTO members(id,email,role,expires,created) VALUES(?,?,?,?,?)",
          m.id,
          m.email,
          m.role,
          0,
          Date.now(),
        ],
      ]);
      server.middlewares.use(async (req, out, next) => {
        if (!req.url.startsWith("/api/")) return next();
        const origin = "http://" + req.headers.host;
        const parts = [];
        for await (const c of req) parts.push(c);
        const r = await api(
          new Request(origin + req.url, {
            method: req.method,
            headers: req.headers,
            body: parts.length ? Buffer.concat(parts) : undefined,
          }),
          db,
          { origin, identity: async () => m },
        );
        out.writeHead(r.status, { "Content-Type": "application/json" });
        out.end(await r.text());
      });
    },
  };
}
