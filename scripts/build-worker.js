import { build } from "esbuild";
import fs from "node:fs";
import path from "node:path";
if (fs.existsSync(".openai/hosting.json")) {
  const assets = {};
  for (const file of fs.readdirSync("dist", { recursive: true })) {
    const p = path.join("dist", file);
    if (fs.statSync(p).isFile())
      assets["/" + file.replaceAll("\\", "/")] = [
        {
          ".css": "text/css",
          ".js": "application/javascript",
          ".svg": "image/svg+xml",
          ".woff2": "font/woff2",
          ".html": "text/html; charset=utf-8",
        }[path.extname(p)] || "text/plain",
        fs.readFileSync(p).toString("base64"),
      ];
  }
  await build({
    entryPoints: ["server/worker.js"],
    bundle: true,
    platform: "browser",
    target: "es2022",
    format: "esm",
    minify: true,
    outfile: "dist/server/index.js",
    plugins: [
      {
        name: "assets",
        setup(b) {
          b.onResolve({ filter: /^virtual:assets$/ }, () => ({
            path: "assets",
            namespace: "inline",
          }));
          b.onLoad({ filter: /.*/, namespace: "inline" }, () => ({
            contents: "export const assets=" + JSON.stringify(assets),
          }));
        },
      },
    ],
  });
}
