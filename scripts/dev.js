// Launches both backend API server and Vite dev server cleanly for `npm run dev`
import { spawn } from "node:child_process";

const children = [];

function start(name, cmd, args) {
  const proc = spawn(cmd, args, {
    stdio: "inherit",
    shell: process.platform === "win32",
    env: process.env,
  });
  proc.on("exit", (code) => {
    if (code && code !== 0) {
      console.error(`[${name}] exited with code ${code}`);
    }
  });
  children.push(proc);
  return proc;
}

start("api", "node", ["server/start.js"]);
start("web", "npx", ["vite"]);

function shutdown() {
  for (const child of children) {
    try {
      child.kill("SIGTERM");
    } catch {}
  }
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
