import { api, resp, audit } from "./core.js";
import { assets } from "virtual:assets";
function adapter(d1) {
  const stmt = (sql, ...params) =>
    params.length ? d1.prepare(sql).bind(...params) : d1.prepare(sql);
  return {
    one: (...args) => stmt(...args).first(),
    all: async (...args) => (await stmt(...args).all()).results,
    batch: async (queries) =>
      (await d1.batch(queries.map((q) => stmt(...q)))).map(
        (r) => r.meta.changes,
      ),
  };
}
async function hosted(req, db) {
  const sub = req.headers.get("oai-authenticated-user-id");
  if (!sub) return null;
  let owner = await db.one("SELECT * FROM members WHERE role='owner'");
  if (!owner) {
    const address =
      req.headers.get("oai-authenticated-user-email") || "Site owner";
    await db.batch([
      [
        "INSERT INTO members(id,email,subject,role,expires,created) VALUES(?,?,?,'owner',0,?) ON CONFLICT(id) DO NOTHING",
        "00000000-0000-4000-8000-000000000001",
        address,
        sub,
        Date.now(),
      ],
    ]);
    owner = await db.one("SELECT * FROM members WHERE role='owner'");
  }
  return owner?.subject === sub ? owner : null;
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/"))
      return api(req, adapter(env.DB), {
        identity: hosted,
        origin: url.origin,
        GEMINI_API_KEY: env.GEMINI_API_KEY,
        GEMINI_MODEL: env.GEMINI_MODEL,
        VT_API_KEY: env.VT_API_KEY,
      });
    const path = url.pathname === "/" ? "/index.html" : url.pathname;
    if (!Object.hasOwn(assets, path))
      return new Response("Missing", { status: 404 });
    const [mime, data] = assets[path];
    return new Response(
      Uint8Array.from(atob(data), (c) => c.charCodeAt(0)),
      {
        headers: {
          "content-type": mime,
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
          "cache-control": path.startsWith("/assets/")
            ? "private, max-age=86400"
            : "no-store",
        },
      },
    );
  },
};
