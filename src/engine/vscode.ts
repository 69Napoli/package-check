// Analysis of Visual Studio Code extensions (.vsix). An extension has no
// install script: its code runs by itself when the editor starts it.

import type { Risk } from "./risk";
import type { PackageFile } from "./tar";
import { CODE_RULES, type CodeRule } from "./rules";
import { POPULAR_VSCODE } from "./popularOther";
import { age, BINARY_FILE, conclude, days, list, readCode, scanCode, stripComments, type PackageReport, type Reason } from "./analyze";

export const VSCODE_RULES: CodeRule[] = [
  ...CODE_RULES,
  { id: "vm", risk: "medium", title: "Runs code in a separate sandbox", why: "The vm module executes text as code. Together with a download, that code can be anything.",
    re: /require\(\s*["'](?:node:)?vm["']\s*\)|from\s*["'](?:node:)?vm["']/ },
  { id: "hidden-shell", risk: "critical", title: "Downloads and runs something through PowerShell", why: "Hidden or encoded PowerShell that fetches a file is how most malicious extensions install their payload.",
    re: /powershell[^\n]{0,160}(?:-w(?:indowstyle)?["',\s]+hidden|-e(?:nc|ncodedcommand)["',\s]+[A-Za-z0-9+/=]{20}|\biex\b|\birm\b|\biwr\b|Invoke-(?:WebRequest|Expression|RestMethod)|DownloadString|DownloadFile)/i },
];

const CODE = /\.(?:[cm]?js|sh|ps1|bat|cmd)$/i;
const KNOWN_INSTALLS = 50_000;
const decoder = new TextDecoder();

interface ExtensionManifest { displayName?: string; activationEvents?: string[]; main?: string; browser?: string; extensionDependencies?: string[]; extensionPack?: string[]; repository?: unknown; contributes?: { commands?: unknown[]; themes?: unknown[]; iconThemes?: unknown[]; snippets?: unknown[] } }

export interface VscodeInput {
  /** publisher.name */
  name: string; version: string; description?: string; displayName?: string; files: PackageFile[];
  publisher?: string | null; verified?: boolean; installs?: number | null;
  published?: string | null; created?: string | null; previousVersion?: string | null; now?: number;
}

const squash = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

/** A widely installed extension this one shares its title or name with, from another publisher. */
export function imitatedExtension(id: string, displayName: string, installs: number | null): string | null {
  if (installs == null || installs >= KNOWN_INSTALLS || POPULAR_VSCODE[id]) return null;
  const [publisher, name] = id.toLowerCase().split(".");
  const title = squash(displayName);
  for (const [other, otherTitle] of Object.entries(POPULAR_VSCODE)) {
    const [p, n] = other.toLowerCase().split(".");
    if (p === publisher) continue;
    if ((title.length >= 5 && title === squash(otherTitle)) || (n.length >= 6 && n === name)) return other;
  }
  return null;
}

export function analyzeVscode(input: VscodeInput): PackageReport {
  const now = input.now ?? Date.now();
  // Everything outside extension/ is packaging.
  const files = input.files.filter(f => f.name.startsWith("extension/")).map(f => ({ ...f, name: f.name.slice("extension/".length) }));
  let manifest: ExtensionManifest = {};
  const pj = files.find(f => f.name === "package.json");
  if (pj) { try { manifest = JSON.parse(decoder.decode(pj.data)); } catch { /* judged on its code alone */ } }
  const own = files.filter(f => !f.name.startsWith("node_modules/"));
  const { code, skipped } = readCode(own, CODE);
  const scan = scanCode(code, VSCODE_RULES, new Set(), stripComments);
  const { hits, obfuscated } = scan;

  const reasons: Reason[] = [];
  let score = 0;
  const add = (points: number, risk: Risk, text: string) => { score += points; reasons.push({ risk, text }); };
  const at = (id: string) => hits.find(h => h.rule.id === id);
  const size = [...code.values()].reduce((n, t) => n + t.length, 0);
  const small = size < 60_000;
  const events = manifest.activationEvents ?? [];
  const eager = events.some(e => e === "*" || e === "onStartupFinished");
  const main = manifest.main ?? manifest.browser ?? null;

  const flat: [string, number, Risk, string][] = [
    ["hidden-shell", small ? 75 : 15, small ? "critical" : "medium", "Downloads or runs something through hidden PowerShell"],
    ["reverse-shell", 75, "critical", "Can open a remote shell to somebody else"],
    ["invisible", 75, "critical", "Hides data in invisible characters"],
    ["wipe", 60, "critical", "Contains a command that deletes your home folder"],
    ["decode-run", 60, "critical", "Runs code it has just decoded"],
    ["catcher", 50, "high", "Reports to a request-catcher site"],
    ["offscreen", 45, "high", "Pushes code off the screen with hundreds of spaces"],
    ["hidden-names", 45, "high", "Hides the names of what it uses"],
  ];
  for (const [id, points, risk, text] of flat) if (at(id)) add(points, risk, `${text} (${at(id)!.file})`);
  if (obfuscated.length) add(50, "high", `Contains scrambled, unreadable code (${list(obfuscated.map(o => o.file), 2)})`);
  if (at("pipe-shell")) add(small ? 60 : 20, small ? "critical" : "medium", `Downloads a script and runs it (${at("pipe-shell")!.file})`);
  if (at("exfil")) add(small ? 45 : 15, small ? "high" : "medium", `Mentions a chat webhook, bot or tunnel address (${at("exfil")!.file})`);
  if (small) {
    if (at("ip-url") && at("exec")) add(50, "high", `Contacts a bare IP address and starts other programs (${at("ip-url")!.file})`);
    else if (at("network") && at("exec") && eager) add(35, "high", "A very small extension that goes online and starts other programs as soon as the editor opens");
    if ((at("vm") || at("eval")) && at("network")) add(45, "high", `Goes online and runs code built from text (${(at("vm") ?? at("eval"))!.file})`);
    if (at("secrets") && at("network")) add(50, "high", `Looks for saved credentials and goes online (${at("secrets")!.file})`);
    if (at("env-dump") && at("network")) add(45, "high", `Collects all environment variables and goes online (${at("env-dump")!.file})`);
    else if (at("recon") && at("network")) add(30, "medium", `Identifies your computer and goes online (${at("recon")!.file})`);
  }
  const looksOnly = !!(manifest.contributes?.themes ?? manifest.contributes?.iconThemes) && !manifest.contributes?.commands;
  if (looksOnly && main && (at("exec") || at("network"))) add(40, "high", `Presents itself as a theme but its code ${at("exec") ? "starts other programs" : "goes online"}`);

  const imitates = imitatedExtension(input.name, input.displayName ?? manifest.displayName ?? "", input.installs ?? null);
  if (imitates) add(45, "high", `Has the same name as the popular extension "${imitates}", from a different publisher`);
  const packageAge = days(input.created, now);
  const versionAge = days(input.published, now);
  if (packageAge != null && packageAge < 30) add(15, "medium", `The extension first appeared ${age(packageAge)}`);
  else if (versionAge != null && versionAge < 3) add(5, "low", `This version was published ${age(versionAge)} — bad releases are usually caught within a few days`);
  if (input.installs != null && input.installs < 100) add(5, "low", `Only ${input.installs} installs`);

  const when = !main ? [] : [{
    name: eager ? "as soon as the editor opens" : events.length ? events.slice(0, 4).join(", ") + (events.length > 4 ? "…" : "") : "when one of its features is used",
    command: main, files: [] as string[],
  }];
  return {
    ecosystem: "vscode", name: input.name, version: input.version, description: input.description ?? "", ...conclude(score, reasons), ...scan,
    installScripts: when, binaries: files.filter(f => BINARY_FILE.test(f.name)).map(f => f.name),
    imitates, advisories: [], skipped, dependencies: [...(manifest.extensionDependencies ?? []), ...(manifest.extensionPack ?? [])],
    files: own.map(f => ({ name: f.name, size: f.size })),
    publisher: input.publisher ?? input.name.split(".")[0], provenance: input.verified ?? null,
    published: input.published ?? null, created: input.created ?? null, downloads: input.installs ?? null,
    previousVersion: input.previousVersion ?? null, sources: code,
  };
}
