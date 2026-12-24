// GitHub Action: checks the packages in a lockfile. Known malware and look-alike
// names are looked for in the whole file; packages a pull request adds or
// updates are also downloaded and read. Nothing is installed or run.

import fs from "node:fs";
import path from "node:path";
import { auditProject, parseLockfile, type LockedPackage } from "./engine/lockfile";
import { loadPackage } from "./engine/sources";
import type { PackageReport } from "./engine/analyze";

const LOCKFILES = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"];
const WORKERS = 4;
const LIMIT: Record<string, number> = { dangerous: 70, careful: 35, never: Infinity };

const input = (name: string, fallback: string): string => process.env[`INPUT_${name.toUpperCase()}`]?.trim() || fallback;
// Package names and messages come from strangers: keep them from being read as workflow commands or markup.
const command = (s: string): string => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const cell = (s: string): string => s.replace(/[\r\n]+/g, " ").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/([\\|`*_[\]])/g, "\\$1");
const count = (n: number): string => `${n} package${n === 1 ? "" : "s"}`;
const say = (line: string): void => { process.stdout.write(`${command(line)}\n`); };
const annotate = (level: "error" | "warning", file: string, text: string): void => { process.stdout.write(`::${level} file=${command(file).replace(/[:,]/g, c => (c === ":" ? "%3A" : "%2C"))}::${command(text)}\n`); };

/** The same lockfile before this change, or null when there's nothing to compare with. */
async function lockfileBefore(file: string): Promise<string | null> {
  const { GITHUB_EVENT_PATH, GITHUB_REPOSITORY, GITHUB_API_URL = "https://api.github.com" } = process.env;
  if (!GITHUB_EVENT_PATH || !GITHUB_REPOSITORY || !fs.existsSync(GITHUB_EVENT_PATH)) return null;
  const event = JSON.parse(fs.readFileSync(GITHUB_EVENT_PATH, "utf8"));
  const ref: string | undefined = event.pull_request?.base?.sha ?? event.before;
  if (!ref || /^0+$/.test(ref)) return null;
  const token = input("token", "");
  const res = await fetch(`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/contents/${file.split("/").map(encodeURIComponent).join("/")}?ref=${ref}`, {
    headers: { Accept: "application/vnd.github.raw+json", "User-Agent": "infoseckit-package-check", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub answered ${res.status} for the previous lockfile`);
  return res.text();
}

async function readPackages(list: LockedPackage[]): Promise<{ reports: PackageReport[]; unread: string[] }> {
  const queue = [...list], reports: PackageReport[] = [], unread: string[] = [];
  await Promise.all(Array.from({ length: WORKERS }, async () => {
    for (let p = queue.shift(); p; p = queue.shift()) {
      try {
        const pkg = await loadPackage({ ecosystem: "npm", name: p.name, version: p.version });
        // Known problems were already looked up for the whole lockfile.
        reports.push(await pkg.analyze(pkg.version, { lookups: false }));
      } catch (e) { unread.push(`${p.name}@${p.version}: ${e instanceof Error ? e.message : "couldn't be read"}`); }
    }
  }));
  return { reports: reports.sort((a, b) => b.score - a.score), unread };
}

async function main(): Promise<void> {
  const root = process.env.GITHUB_WORKSPACE ?? process.cwd();
  const file = input("lockfile", LOCKFILES.find(f => fs.existsSync(path.join(root, f))) ?? "");
  if (!file) throw new Error(`No lockfile found. Expected ${LOCKFILES.join(", ")}, or set the "lockfile" input`);
  const failOn = input("fail-on", "dangerous").toLowerCase();
  if (!(failOn in LIMIT)) throw new Error('"fail-on" must be dangerous, careful or never');
  const max = Number(input("max-packages", "40"));
  if (!Number.isInteger(max) || max < 0) throw new Error('"max-packages" must be a whole number');

  const lock = parseLockfile(fs.readFileSync(path.join(root, file), "utf8"));
  const audit = await auditProject(lock, say);

  let changed: LockedPackage[] = [];
  let note = "Nothing to compare with, so only known problems and names were checked.";
  try {
    const before = await lockfileBefore(file);
    if (before) {
      const had = new Set(parseLockfile(before).packages.map(p => `${p.name}@${p.version}`));
      changed = lock.packages.filter(p => p.version && !p.outside && !had.has(`${p.name}@${p.version}`));
      note = `${count(changed.length)} added or updated.`;
    }
  } catch (e) { note = `The previous lockfile couldn't be read (${e instanceof Error ? e.message : "unknown error"}), so only known problems and names were checked.`; }
  const ordered = [...changed].sort((a, b) => Number(b.direct) - Number(a.direct) || Number(!!b.installScript) - Number(!!a.installScript));
  const { reports, unread } = await readPackages(ordered.slice(0, max));

  if (changed.length) note += ` ${reports.length} of ${changed.length} read.`;
  if (changed.length > max) note += ` The limit is ${max} (max-packages).`;

  const malware = audit.issues.filter(i => i.kind === "malware");
  const listed = new Set(malware.map(i => `${i.pkg.name}@${i.pkg.version}`));
  const flagged = reports.filter(r => r.score >= 35 && !listed.has(`${r.name}@${r.version}`));
  const shown = new Set(flagged.map(r => `${r.name}@${r.version}`));
  const others = audit.issues.filter(i => i.kind === "outside" || (i.kind === "lookalike" && !shown.has(`${i.pkg.name}@${i.pkg.version}`)));
  const vulnerable = audit.issues.filter(i => i.kind === "vulnerable");
  for (const i of malware) annotate("error", file, `${i.pkg.name}@${i.pkg.version}: ${i.text}`);
  for (const r of flagged) annotate(r.score >= LIMIT[failOn] ? "error" : "warning", file, `${r.name}@${r.version} — ${r.verdict}: ${r.reasons[0].text}`);
  for (const i of others) annotate("warning", file, `${i.pkg.name}: ${i.text}`);
  if (audit.osvFailed) annotate("warning", file, "The list of known problems couldn't be fully checked");

  const rows = [
    ...malware.map(i => [`${i.pkg.name}@${i.pkg.version}`, "Known malware", i.text]),
    ...flagged.map(r => [`${r.name}@${r.version}`, r.verdict, r.reasons.slice(0, 3).map(x => x.text).join("; ")]),
    ...others.map(i => [`${i.pkg.name}@${i.pkg.version}`, "Check it", i.text]),
  ];
  const summary = [
    "## Package check", "", `${count(audit.total)} in \`${file}\`. ${note}`, "",
    ...(rows.length ? ["| Package | Result | Why |", "|---|---|---|", ...rows.map(r => `| ${r.map(cell).join(" | ")} |`)] : ["No suspicious packages found."]), "",
    ...(vulnerable.length ? [`${count(vulnerable.length)} with known vulnerabilities.`, ""] : []),
    ...(unread.length ? ["Not read:", "", ...unread.map(u => `- ${cell(u)}`), ""] : []),
    "Checked with [InfoSecKit Package Analyzer](https://www.infoseckit.com/package). A clean result means nothing suspicious was found, not a guarantee.", "",
  ].join("\n");
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
  else process.stdout.write(summary);
  const bad = malware.length + flagged.filter(r => r.score >= LIMIT[failOn]).length;
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `flagged=${malware.length + flagged.length}\n`);
  say(`${count(audit.total)} checked, ${reports.length} read, ${malware.length + flagged.length} flagged`);
  if (bad && failOn !== "never") process.exitCode = 1;
}

main().catch(e => {
  process.stdout.write(`::error::${command(e instanceof Error ? e.message : "The package check failed")}\n`);
  process.exitCode = 1;
});
