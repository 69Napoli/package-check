import type { Risk } from "./risk";
import type { PackageFile } from "./tar";
import { compareVersions, type Advisory, type Manifest } from "./registry";
import { CODE_RULES, SCRIPT_RULES, type CodeRule } from "./rules";
import { POPULAR } from "./popular";

export type Verdict = "Dangerous" | "Be careful" | "Low risk" | "Looks fine";

export interface Hit { rule: CodeRule; file: string; line: number; snippet: string; atInstall: boolean }
export interface InstallScript { name: string; command: string; files: string[] }
export interface Reason { text: string; risk: Risk }

export interface PackageInput {
  manifest: Manifest;
  files: PackageFile[];
  /** Release before this one, from the registry — used to spot what an update quietly changed. */
  previous?: Manifest | null;
  published?: string | null;
  created?: string | null;
  downloads?: number | null;
  advisories?: Advisory[] | null;
  /** Dependencies this version added, with the date each first appeared on npm. */
  newDependencies?: { name: string; created: string | null }[];
  now?: number;
}

export type Ecosystem = "npm" | "pypi" | "vscode";

export interface PackageReport {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  description: string;
  verdict: Verdict;
  score: number;
  reasons: Reason[];
  installScripts: InstallScript[];
  hits: Hit[];
  hosts: { host: string; files: string[] }[];
  obfuscated: { file: string; reason: string; atInstall: boolean }[];
  binaries: string[];
  imitates: string | null;
  advisories: Advisory[] | null;
  dependencies: string[];
  files: { name: string; size: number }[];
  /** Code files too large to read. */
  skipped: string[];
  publisher: string | null;
  /** Verified build (npm) or verified publisher (VS Code); null when the store does not say. */
  provenance: boolean | null;
  published: string | null;
  created: string | null;
  downloads: number | null;
  previousVersion: string | null;
  /** Text of every code file that was read, kept for comparing versions. */
  sources: Map<string, string>;
}

const DAY = 86_400_000;
const CODE_FILE = /\.(?:[cm]?jsx?|[cm]?tsx?|sh|ps1|bat|cmd|py)$/i;
export const BINARY_FILE = /\.(?:node|exe|dll|so|dylib|scr|msi)$/i;
// Tests, docs and examples ship in many packages but don't run in yours.
const SIDE_PATH = /(^|\/)(?:\.github|\.circleci|tests?|__tests__|spec|examples?|docs?|benchmarks?|fixtures?|demos?)\//i;
const MAX_CODE_FILE = 6 * 1024 * 1024;
const MAX_HITS_PER_FILE = 2;
/** An installer that loads a whole application isn't running all of it; stay near the script. */
const MAX_FOLLOWED = 25;
const POPULAR_DOWNLOADS = 50_000;
/** Scripts npm runs by itself when somebody installs the package. */
const AUTO_SCRIPTS = ["preinstall", "install", "postinstall"];

export const decoder = new TextDecoder();

export function stripComments(src: string): string {
  const blank = (m: string) => m.replace(/[^\n]/g, " ");
  return src
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .replace(/(^|[\s;{}(),])\/\/[^\n]*/g, (m, pre: string) => pre + " ".repeat(m.length - pre.length));
}

export function snippetAt(src: string, index: number): { line: number; snippet: string } {
  let line = 1;
  for (let i = src.indexOf("\n"); i >= 0 && i < index; i = src.indexOf("\n", i + 1)) line++;
  const start = Math.max(0, index - 40);
  const text = src.slice(start, start + 160).replace(/\s+/g, " ").trim();
  return { line, snippet: `${start > 0 ? "…" : ""}${text}…` };
}

function obfuscationReason(src: string): string | null {
  const hexVars = (src.match(/\b_0x[0-9a-f]{4,6}\b/g) ?? []).length;
  if (hexVars > 30) return `${hexVars} scrambled _0x… names`;
  const escapes = (src.match(/\\x[2-7][0-9a-f]/gi) ?? []).length;
  const plain = (src.match(/\\u00[2-7][0-9a-f]/gi) ?? []).length;
  if (plain > 200 && (plain * 6) / src.length > 0.03) return "ordinary letters written as \\u codes";
  // Character tables use many escapes too, but they're a small part of the file.
  if (escapes > 300 && (escapes * 4) / src.length > 0.3) return "text written almost entirely as \\x codes";
  return null;
}

const HOST_RE = /\b(?:https?|wss?):\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?=[:/"'`\s)?#\\]|$)/gi;
const DOC_HOST = /(^|\.)(?:github\.com|githubusercontent\.com|npmjs\.(?:com|org)|w3\.org|mozilla\.org|nodejs\.org|example\.(?:com|org|net)|ecma-international\.org|tc39\.es|wikipedia\.org|stackoverflow\.com|opensource\.org|apache\.org|json-schema\.org|schema\.org|ietf\.org|unicode\.org|whatwg\.org|typescriptlang\.org|reactjs\.org|react\.dev|feross\.org|microsoft\.com|chromium\.org|google\.com|localhost)$/i;

export function readCode(files: PackageFile[], pattern: RegExp): { code: Map<string, string>; skipped: string[] } {
  const code = new Map<string, string>();
  const skipped: string[] = [];
  for (const f of files) {
    if (!pattern.test(f.name) || /\.d\.[cm]?ts$/i.test(f.name)) continue;
    if (f.size > MAX_CODE_FILE) skipped.push(f.name); else code.set(f.name, decoder.decode(f.data));
  }
  return { code, skipped };
}

/** Runs the rules over the code and collects the servers it mentions. */
export function scanCode(code: Map<string, string>, rules: CodeRule[], installFiles: Set<string>, strip: (src: string) => string): Pick<PackageReport, "hits" | "hosts" | "obfuscated"> {
  const hits: Hit[] = [];
  const hosts = new Map<string, Set<string>>();
  const obfuscated: PackageReport["obfuscated"] = [];
  for (const [file, text] of code) {
    const atInstall = installFiles.has(file);
    if (!atInstall && SIDE_PATH.test(file)) continue;
    const src = strip(text);
    for (const rule of rules) {
      const re = new RegExp(rule.re.source, rule.re.flags + "g");
      // Rules about hiding have to see the raw file: blanked-out comments leave
      // long runs of spaces that look like code pushed off the screen.
      const subject = rule.id === "invisible" || rule.id === "offscreen" ? text : src;
      for (let m = re.exec(subject), n = 0; m && n < MAX_HITS_PER_FILE; m = re.exec(subject), n++) hits.push({ rule, file, atInstall, ...snippetAt(text, m.index) });
    }
    for (const m of src.matchAll(HOST_RE)) {
      const host = m[1].toLowerCase();
      if (DOC_HOST.test(host)) continue;
      hosts.set(host, (hosts.get(host) ?? new Set()).add(file));
    }
    const reason = obfuscationReason(src);
    if (reason) obfuscated.push({ file, reason, atInstall });
  }
  return { hits, obfuscated, hosts: [...hosts].map(([host, f]) => ({ host, files: [...f] })).sort((a, b) => a.host.localeCompare(b.host)) };
}

export function conclude(total: number, reasons: Reason[]): Pick<PackageReport, "score" | "verdict" | "reasons"> {
  const score = Math.min(100, total);
  const order: Record<Risk, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  return {
    score, reasons: [...reasons].sort((a, b) => order[a.risk] - order[b.risk]),
    verdict: score >= 70 ? "Dangerous" : score >= 35 ? "Be careful" : score >= 15 ? "Low risk" : "Looks fine",
  };
}

function resolveFile(byName: Map<string, unknown>, from: string, target: string): string | null {
  const stack = from.includes("/") ? from.split("/").slice(0, -1) : [];
  for (const part of target.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") stack.pop(); else stack.push(part);
  }
  const base = stack.join("/");
  return [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}.ts`, base ? `${base}/index.js` : "index.js"].find(n => byName.has(n)) ?? null;
}

/** Files an install script starts, plus everything those load or start from the package. */
function filesRunBy(command: string, code: Map<string, string>, names: Map<string, unknown>, programs: Set<string>): string[] {
  const seen = new Set<string>();
  const queue: string[] = [];
  const add = (f: string | null) => { if (f && !seen.has(f)) { seen.add(f); queue.push(f); } };
  for (const m of command.matchAll(/(?:\b(?:node|bun|deno|tsx|ts-node|sh|bash|python3?)\s+(?:-{1,2}[\w-]+(?:=\S+)?\s+)*|^|&&\s*|;\s*|\|\|\s*)["']?(\.{0,2}[\w@./-]+)["']?/g)) add(resolveFile(names, "", m[1]));
  while (queue.length && seen.size < MAX_FOLLOWED) {
    const file = queue.shift()!;
    const text = stripComments(code.get(file) ?? "");
    // A script can also start another file as a separate process, by its name.
    // Setup scripts often mention the package's own command-line program without running it.
    if (/child_process|Bun\.spawn/.test(text)) {
      for (const m of text.matchAll(/["'`](?:\.{0,2}\/)?([\w@./-]*\w\.[cm]?js)["'`]/g)) {
        const target = resolveFile(names, file, m[1]) ?? resolveFile(names, "", m[1]);
        if (target && !programs.has(target)) add(target);
      }
    }
    for (const m of text.matchAll(/(?:require\(\s*|from\s*|import\(?\s*)["'](\.{1,2}\/?[^"']*)["']/g)) add(resolveFile(names, file, m[1]));
  }
  return [...seen];
}

/** Edit distance where swapping two neighbouring letters counts as one mistake; gives up above 2. */
function distance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
    const cost = a[i - 1] === b[j - 1] ? 0 : 1;
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[a.length][b.length];
}

const squash = (n: string) => n.toLowerCase().replace(/^@/, "").replace(/[-_./]/g, "");

/** The entry of a list of popular names that this one is nearly identical to. */
export function lookalikeOf(name: string, popular: string[]): string | null {
  const s = squash(name);
  // Short names are all close to each other, so one letter proves nothing there.
  if (s.length < 5) return null;
  for (const p of popular) {
    if (p.startsWith("@") && name.startsWith("@") && p.split("/")[0] === name.split("/")[0]) continue;
    const t = squash(p);
    if (t.length < 5) continue;
    if (s === t || distance(s, t) === 1) return p;
  }
  return null;
}

/** A popular npm package whose name this one could be mistaken for. */
export function imitatedPackage(name: string, downloads: number | null): string | null {
  // Without a download count a real, widely used package could be accused by its name alone.
  if (downloads == null || downloads >= POPULAR_DOWNLOADS || POPULAR.includes(name)) return null;
  return lookalikeOf(name, POPULAR);
}

export const list = (items: string[], max = 3) => items.slice(0, max).join(", ") + (items.length > max ? ` and ${items.length - max} more` : "");
export const days = (iso: string | null | undefined, now: number) => (iso ? Math.floor((now - Date.parse(iso)) / DAY) : null);
export const age = (n: number) => (n <= 0 ? "today" : n === 1 ? "yesterday" : `${n} days ago`);

export function analyzePackage(input: PackageInput): PackageReport {
  const { manifest, files, previous = null, downloads = null, advisories = null } = input;
  const now = input.now ?? Date.now();

  // ── Read the code ─────────────────────────────────────────────────────────
  const { code, skipped } = readCode(files, CODE_FILE);

  // The package.json inside the archive is what npm runs, so it wins over the registry's copy.
  let inner: Partial<Manifest> = {};
  const pj = files.find(f => f.name === "package.json");
  if (pj) { try { inner = JSON.parse(decoder.decode(pj.data)); } catch { /* fall back to the registry copy */ } }
  const scripts = inner.scripts ?? manifest.scripts ?? {};
  const names = new Map(files.filter(f => CODE_FILE.test(f.name)).map(f => [f.name, f]));
  const programs = new Set(Object.values(typeof inner.bin === "string" ? { bin: inner.bin } : inner.bin ?? {}).map(b => resolveFile(names, "", String(b))).filter((b): b is string => !!b));
  const installScripts: InstallScript[] = AUTO_SCRIPTS.filter(s => scripts[s]).map(s => ({ name: s, command: scripts[s], files: filesRunBy(scripts[s], code, names, programs) }));
  if (!scripts.install && !scripts.preinstall && files.some(f => f.name === "binding.gyp")) installScripts.push({ name: "install", command: "node-gyp rebuild", files: [] });
  const installFiles = new Set(installScripts.flatMap(s => s.files));

  const { hits, hosts, obfuscated } = scanCode(code, CODE_RULES, installFiles, stripComments);

  // ── Weigh it ──────────────────────────────────────────────────────────────
  const reasons: Reason[] = [];
  let score = 0;
  const add = (points: number, risk: Risk, text: string) => { score += points; reasons.push({ risk, text }); };
  const install = (id: string) => hits.some(h => h.atInstall && h.rule.id === id);
  const anywhere = (id: string) => hits.find(h => h.rule.id === id);

  const known = (advisories ?? []).filter(a => a.malicious);
  if (known.length) add(100, "critical", `Listed as malicious in the OSV database (${list(known.map(k => k.id))})`);
  const securityHold = /-security(?:\.\d+)?$/.test(manifest.version) || /security holding package/i.test(manifest.description ?? "");
  if (securityHold) add(100, "critical", "npm replaced this package with an empty one after removing it for security reasons");

  const scriptText = installScripts.map(s => s.command).join("\n");
  const inScript = (id: string) => CODE_RULES.some(r => r.id === id && r.re.test(scriptText));
  if (inScript("exfil") || inScript("catcher")) add(75, "critical", "The install command itself contacts a data drop-off point");
  // Very small packages have no room for a legitimate reason to do some of the things big tools do.
  const codeSize = [...code.values()].reduce((n, t) => n + t.length, 0);
  const tiny = code.size <= 6 && codeSize < 40_000;
  for (const s of installScripts) {
    const bad = SCRIPT_RULES.find(r => r.re.test(s.command));
    if (bad) add(bad.risk === "critical" ? 80 : 45, bad.risk, `The ${s.name} script ${bad.text}`);
  }
  const online = install("network") || install("exfil") || install("catcher") || install("ip-url");
  if (install("decode-run")) add(80, "critical", "Decodes hidden code and runs it during install");
  if (obfuscated.some(o => o.atInstall)) add(75, "critical", "Runs scrambled, unreadable code during install");
  if (install("exfil") || install("catcher")) add(75, "critical", "Contacts a data drop-off point (webhook, bot or request catcher) during install");
  // Installers that fetch a program honour the registry address set in .npmrc; that alone isn't theft.
  const secretHits = hits.filter(h => h.atInstall && h.rule.id === "secrets");
  const onlyRegistry = secretHits.every(h => /\.npmrc/.test(h.snippet) && !/\.ssh|\.aws|git-credentials/.test(h.snippet) && /npm_config_registry|registry\.npmjs\.org/.test(code.get(h.file) ?? ""));
  if (secretHits.length && online) {
    if (onlyRegistry) add(20, "medium", "Reads your npm settings file and goes online during install — normal for tools that download a program");
    else add(75, "critical", "Looks for saved credentials and goes online during install");
  }
  if (install("env-dump") && online) add(60, "critical", "Collects all environment variables and goes online during install");
  if (install("recon") && online) add(40, "high", "Identifies your computer and goes online during install");
  if (install("spread")) add(60, "critical", "Can publish packages or edit repositories during install");
  if (install("persist")) add(50, "high", "Sets something to start again later during install");
  if (install("reverse-shell")) add(80, "critical", "Opens a remote shell to somebody else during install");
  else if (anywhere("reverse-shell")) add(70, "critical", `Can open a remote shell to somebody else (${anywhere("reverse-shell")!.file})`);
  if (install("system-files")) add(60, "critical", "Reads the list of accounts on your computer during install");
  if (install("hidden-names") || install("xor-text")) add(65, "critical", "Hides the names of the modules and commands it uses during install");
  if (install("runtime")) add(55, "high", "Downloads a second JavaScript runtime and hands over to it during install");
  if (install("eval") && install("network")) add(45, "high", "Goes online and runs code built from text during install");
  if (install("pipe-shell")) add(75, "critical", "Downloads a script and runs it during install");
  if (install("detached")) add(tiny ? 40 : 25, tiny ? "high" : "medium", "Leaves a hidden program running after the install");
  const unread = skipped.filter(f => installFiles.has(f));
  if (unread.length) add(45, "high", `Runs a file too large to be ordinary code during install (${unread[0]})`);
  if (install("ip-url")) add(40, "high", "Contacts a bare IP address during install");

  if (!install("decode-run") && anywhere("decode-run")) add(45, "high", `Runs code it has just decoded (${anywhere("decode-run")!.file})`);
  if (anywhere("invisible")) add(75, "critical", `Hides data in invisible characters (${anywhere("invisible")!.file})`);
  if (anywhere("offscreen")) add(45, "high", `Pushes code off the screen with hundreds of spaces (${anywhere("offscreen")!.file})`);
  if (anywhere("wipe")) add(60, "critical", `Contains a command that deletes your home folder (${anywhere("wipe")!.file})`);
  if (obfuscated.length && !obfuscated.some(o => o.atInstall)) add(50, "high", `Contains scrambled, unreadable code (${list(obfuscated.map(o => o.file), 2)})`);
  if (!install("hidden-names") && !install("xor-text") && anywhere("hidden-names")) add(40, "high", `Hides the names of what it uses (${anywhere("hidden-names")!.file})`);
  if (!install("system-files") && anywhere("system-files")) add(15, "medium", `Mentions the system's account file (${anywhere("system-files")!.file})`);
  // Release tools publish too, but they are real projects with a lot more in them than a publish loop.
  const publisher = hits.find(h => h.rule.id === "spread" && /npm\s+publish/.test(h.snippet));
  const loops = publisher && /Math\.random|setInterval|setTimeout|while\s*[([]|uniqueNames/.test(code.get(publisher.file) ?? "");
  if (!install("spread") && publisher && loops && code.size <= 12) add(40, "high", `Publishes packages to npm over and over (${publisher.file})`);
  if (!install("catcher") && anywhere("catcher")) add(45, "high", `Reports to a request-catcher site (${anywhere("catcher")!.file})`);
  if (!install("pipe-shell") && anywhere("pipe-shell")) add(35, "high", `Downloads a script and runs it (${anywhere("pipe-shell")!.file})`);
  const together = (...ids: string[]) => { const at = ids.map(id => new Set(hits.filter(h => h.rule.id === id).map(h => h.file))); return [...at[0]].find(f => at.every(s => s.has(f))); };
  if (tiny && !online) {
    const steals = together("env-dump", "network");
    const spies = hits.some(h => h.rule.id === "recon" && /hostname\(\)|userInfo\(\)|whoami/.test(h.snippet)) ? together("recon", "network") : undefined;
    if (steals) add(45, "high", `A very small package that collects all environment variables and goes online (${steals})`);
    else if (spies) add(35, "high", `A very small package that identifies your computer and goes online (${spies})`);
  }
  const fromUrl = Object.entries({ ...manifest.dependencies, ...inner.dependencies, ...inner.optionalDependencies }).filter(([, v]) => /^https?:\/\//.test(v) && !/^https?:\/\/(?:[\w-]+\.)*(?:github|githubusercontent|gitlab|npmjs|sheetjs)\.(?:com|org)\//.test(v));
  if (fromUrl.length) add(45, "high", `Pulls a dependency from outside npm, where it can change at any time (${list(fromUrl.map(([n, v]) => `${n} from ${v.split("/")[2]}`), 2)})`);
  if (!install("exfil") && anywhere("exfil")) add(25, "medium", `Mentions a webhook, bot or request-catcher address (${anywhere("exfil")!.file})`);

  const imitates = imitatedPackage(manifest.name, downloads);
  if (imitates) add(35, "high", `The name is almost identical to the popular package "${imitates}"`);

  // ── What this release changed ─────────────────────────────────────────────
  if (previous) {
    const before = previous.scripts ?? {};
    const added = installScripts.filter(s => !before[s.name] && s.command !== "node-gyp rebuild");
    if (added.length) add(25, "medium", `This version added a script that runs at install (${added.map(s => s.name).join(", ")}) — ${previous.version} had none`);
    const publishedSafely = !!previous.dist.attestations && !manifest.dist.attestations;
    if (publishedSafely) add(20, "medium", `${previous.version} was published from a verified build; this version wasn't`);
    const fresh = (input.newDependencies ?? []).filter(d => { const n = days(d.created, now); return n != null && n < 30; });
    if (fresh.length) add(45, "high", `This version added a dependency that is itself brand new (${list(fresh.map(d => d.name))})`);
  }

  const packageAge = days(input.created, now);
  const versionAge = days(input.published, now);
  if (packageAge != null && packageAge < 30) add(15, "medium", `The package first appeared on npm ${age(packageAge)}`);
  else if (versionAge != null && versionAge < 3) add(5, "low", `This version was published ${age(versionAge)} — bad releases are usually caught within a few days`);
  if (downloads != null && downloads < 100) add(5, "low", `Only ${downloads} downloads last week`);

  const vulns = (advisories ?? []).filter(a => !a.malicious);
  if (vulns.length) add(15, "medium", `${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"} in this version — a newer one may fix ${vulns.length === 1 ? "it" : "them"}`);
  if (manifest.deprecated) add(5, "low", "The author marked this version as deprecated");
  if (installScripts.length && !reasons.some(r => r.text.includes("install"))) {
    add(install("network") || install("exec") ? 10 : 5, "low", install("network") ? "Downloads something when you install it — normal for tools that ship a program" : "Runs a script when you install it");
  }

  return {
    name: manifest.name, version: manifest.version, description: manifest.description ?? "",
    ecosystem: "npm", ...conclude(score, reasons),
    installScripts, hits,
    hosts, obfuscated, imitates, advisories, skipped,
    binaries: files.filter(f => BINARY_FILE.test(f.name)).map(f => f.name),
    dependencies: Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies }),
    files: files.map(f => ({ name: f.name, size: f.size })),
    publisher: manifest._npmUser?.name ?? null,
    provenance: !!manifest.dist.attestations,
    published: input.published ?? null, created: input.created ?? null, downloads,
    previousVersion: previous?.version ?? null,
    sources: code,
  };
}

export function addedDependencies(manifest: Manifest, previous: Manifest | null): string[] {
  if (!previous) return [];
  const before = { ...previous.dependencies, ...previous.optionalDependencies };
  return Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies }).filter(d => !before[d]);
}

export interface PackageDiff {
  addedFiles: string[]; removedFiles: string[]; changedFiles: string[];
  newBehaviours: string[]; newHosts: string[]; newDependencies: string[]; removedDependencies: string[]; newScripts: string[];
  code: CodeChange[];
}

export interface CodeChange { file: string; isNew: boolean; added: number; lines: { line: number; text: string; flags: string[] }[]; flagged: boolean; minified: boolean }

const MAX_LINE = 300;
const MAX_LINES_SHOWN = 40;

/** Lines the newer file has and the older one didn't, with the rules they trip. */
function addedLines(file: string, before: string | undefined, after: string): CodeChange | null {
  const old = new Map<string, number>();
  for (const l of (before ?? "").split("\n")) { const k = l.trim(); old.set(k, (old.get(k) ?? 0) + 1); }
  const fresh: CodeChange["lines"] = [];
  let minified = false;
  after.split("\n").forEach((text, i) => {
    const key = text.trim();
    if (!key) return;
    const left = old.get(key) ?? 0;
    if (left > 0) { old.set(key, left - 1); return; }
    if (text.length > 2000) minified = true;
    const flags = CODE_RULES.filter(r => r.risk !== "low" && r.re.test(text)).map(r => r.title);
    // In a very long line, show the part that matters rather than the start.
    const hit = flags.length ? CODE_RULES.filter(r => r.risk !== "low").map(r => text.search(r.re)).filter(n => n >= 0).sort((a, b) => a - b)[0] : 0;
    const from = hit > MAX_LINE / 2 ? hit - 60 : 0;
    fresh.push({ line: i + 1, text: (from ? "…" : "") + text.slice(from, from + MAX_LINE).trimEnd() + (text.length > from + MAX_LINE ? "…" : ""), flags });
  });
  if (!fresh.length) return null;
  const flagged = fresh.some(l => l.flags.length);
  const shown = flagged ? [...fresh].sort((a, b) => Number(b.flags.length > 0) - Number(a.flags.length > 0)).slice(0, MAX_LINES_SHOWN).sort((a, b) => a.line - b.line) : fresh.slice(0, MAX_LINES_SHOWN);
  return { file, isNew: before == null, added: fresh.length, lines: shown, flagged, minified };
}

/** Compares two reports; the older version always goes first. */
export function diffPackages(a: PackageReport, b: PackageReport): PackageDiff {
  const [older, newer] = compareVersions(a.version, b.version) <= 0 ? [a, b] : [b, a];
  const size = new Map(older.files.map(f => [f.name, f.size]));
  const names = new Set(newer.files.map(f => f.name));
  const was = (items: string[]) => new Set(items);
  const behaviours = was(older.hits.map(h => h.rule.id));
  const hosts = was(older.hosts.map(h => h.host));
  const deps = was(older.dependencies);
  const scripts = was(older.installScripts.map(s => `${s.name}: ${s.command}`));
  return {
    addedFiles: newer.files.filter(f => !size.has(f.name)).map(f => f.name),
    removedFiles: older.files.filter(f => !names.has(f.name)).map(f => f.name),
    changedFiles: newer.files.filter(f => size.has(f.name) && size.get(f.name) !== f.size).map(f => f.name),
    newBehaviours: [...new Set(newer.hits.filter(h => !behaviours.has(h.rule.id)).map(h => h.rule.title))],
    newHosts: newer.hosts.filter(h => !hosts.has(h.host)).map(h => h.host),
    newDependencies: newer.dependencies.filter(d => !deps.has(d)),
    removedDependencies: older.dependencies.filter(d => !newer.dependencies.includes(d)),
    newScripts: newer.installScripts.map(s => `${s.name}: ${s.command}`).filter(s => !scripts.has(s)),
    code: [...newer.sources]
      .filter(([file, text]) => !SIDE_PATH.test(file) && older.sources.get(file) !== text)
      .map(([file, text]) => addedLines(file, older.sources.get(file), text))
      .filter((c): c is CodeChange => !!c)
      .sort((a, b) => Number(b.flagged) - Number(a.flagged) || Number(b.isNew) - Number(a.isNew) || a.file.localeCompare(b.file)),
  };
}
