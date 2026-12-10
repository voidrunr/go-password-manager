import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const dist = path.join(here, "dist");
mkdirSync(dist, { recursive: true });

const isWin = process.platform === "win32";
const bin = (name) => path.join(here, "node_modules", ".bin", isWin ? `${name}.cmd` : name);

execFileSync(bin("elm"), [
  "make",
  "src/Main.elm",
  "--optimize",
  `--output=${path.join(dist, "elm.js")}`,
], { cwd: here, stdio: "inherit" });

for (const [src, out] of [["src/index.js", "main.js"], ["src/worker.js", "worker.js"]]) {
  execFileSync(bin("esbuild"), [
    src,
    "--bundle",
    "--minify",
    "--format=iife",
    `--outfile=${path.join(dist, out)}`,
  ], { cwd: here, stdio: "inherit" });
}

execFileSync("go", ["build", "-o", path.join(dist, "crypto.wasm"), "./web/wasm"], {
  cwd: root,
  stdio: "inherit",
  env: { ...process.env, GOOS: "js", GOARCH: "wasm" },
});

const goroot = execFileSync("go", ["env", "GOROOT"], { cwd: root }).toString().trim();
copyFileSync(path.join(goroot, "lib", "wasm", "wasm_exec.js"), path.join(dist, "wasm_exec.js"));
copyFileSync(path.join(here, "index.html"), path.join(dist, "index.html"));

console.log("web build complete ->", dist);
