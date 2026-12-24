// Bundles src/ into dist/index.cjs. GitHub runs the committed file as it is,
// so build again and commit dist/ after every change in src/.

import { build } from "esbuild";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

await build({
  absWorkingDir: root,
  entryPoints: ["src/index.ts"],
  outfile: "dist/index.cjs",
  bundle: true, format: "cjs", platform: "node", target: "node24", logLevel: "info",
  banner: { js: "// Built from src/ with `pnpm build`. Do not edit." },
});
