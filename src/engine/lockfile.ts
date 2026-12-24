// Checks every package a project installs, from its lockfile. The file is read
// in the browser; only package names and versions are sent out, to OSV (known
// problems) and, for the few suspicious names, to npm's download counter.

import { compareVersions, fetchDownloads, isMalwareAdvisory, type OsvVuln } from "./registry";
import { imitatedPackage } from "./analyze";

export interface LockedPackage {
  name: string;
  version: string;
  /** null when the lockfile format doesn't record it. */
  installScript: boolean | null;
  /** Where it's downloaded from, when that isn't the npm registry. */
  outside: string | null;
  direct: boolean;
  dev: boolean;
}

export interface Lockfile { kind: "npm" | "yarn" | "pnpm"; packages: LockedPackage[] }

const REGISTRY_HOST = /^https?:\/\/(?:registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmmirror\.com)\//;
const outsideOf = (resolved: unknown) => (typeof resolved === "string" && /^(?:https?|git|ssh|github)/.test(resolved) && !REGISTRY_HOST.test(resolved) ? resolved.replace(/#.*$/, "").slice(0, 160) : null);

interface NpmEntry { version?: string; resolved?: string; hasInstallScript?: boolean; link?: boolean; dev?: boolean; name?: string; dependencies?: Record<string, NpmEntry | string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }

function parseNpm(text: string): LockedPackage[] {
  const lock = JSON.parse(text) as { lockfileVersion?: number; packages?: Record<string, NpmEntry>; dependencies?: Record<string, NpmEntry> };
  const out: LockedPackage[] = [];
  if (lock.packages) {
    const root = lock.packages[""] ?? {};
    const direct = new Set(Object.keys({ ...root.dependencies, ...root.devDependencies, ...root.optionalDependencies }));
    for (const [path, e] of Object.entries(lock.packages)) {
      const at = path.lastIndexOf("node_modules/");
      if (at < 0 || e.link || !e.version) continue;
      const folder = path.slice(at + "node_modules/".length);
      out.push({ name: e.name ?? folder, version: e.version, installScript: !!e.hasInstallScript, outside: outsideOf(e.resolved), direct: at === 0 && direct.has(folder), dev: !!e.dev });
    }
    return out;
  }
  // Lockfile version 1 (npm 6 and older) nests packages and doesn't record install scripts.
  const walk = (deps: Record<string, NpmEntry | string> | undefined, top: boolean) => {
    for (const [name, e] of Object.entries(deps ?? {})) {
      if (typeof e === "string" || !e.version) continue;
      const fromElsewhere = /^(?:https?|git|github|ssh)/.test(e.version);
      out.push({ name, version: fromElsewhere ? "" : e.version, installScript: null, outside: outsideOf(fromElsewhere ? e.version : e.resolved), direct: top, dev: !!e.dev });
      walk(e.dependencies, false);
    }
  };
  walk(lock.dependencies, true);
  return out;
}

function parseYarn(text: string): LockedPackage[] {
  const out: LockedPackage[] = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const head = block.match(/^"?((?:@[^/@\s"]+\/)?[^@\s",]+)@([^\n]*):\s*$/m);
    const version = block.match(/^\s+version:?\s+"?([^"\s]+)"?/m);
    if (!head || !version || /@workspace:/.test(block.split("\n")[0])) continue;
    // "alias@npm:real-name@^1" installs real-name.
    const alias = head[2].match(/^npm:((?:@[^/@\s"]+\/)?[^@\s",]+)@/);
    const resolved = block.match(/^\s+(?:resolved|resolution):?\s+"?([^"\s]+)"?/m)?.[1];
    out.push({ name: alias ? alias[1] : head[1], version: version[1], installScript: null, outside: outsideOf(resolved), direct: false, dev: false });
  }
  return out;
}

function parsePnpm(text: string): LockedPackage[] {
  const from = text.search(/^packages:/m);
  if (from < 0) return [];
  const rest = text.slice(from + "packages:".length);
  const end = rest.search(/^\S/m);
  const section = end < 0 ? rest : rest.slice(0, end);
  const out: LockedPackage[] = [];
  for (const block of section.split(/\n(?= {2}\S)/)) {
    const m = block.match(/^\s*'?\/?((?:@[^/@\s']+\/)?[^/@\s']+)[@/]([0-9][^:('\s]*)/);
    if (!m) continue;
    const tarball = block.match(/tarball:\s*([^,}\s]+)/)?.[1];
    out.push({ name: m[1], version: m[2], installScript: /^\s+requiresBuild:\s*true/m.test(block), outside: outsideOf(tarball), direct: false, dev: /^\s+dev:\s*true/m.test(block) });
  }
  // Only older pnpm versions note which packages have install scripts.
  if (!out.some(p => p.installScript)) return out.map(p => ({ ...p, installScript: null }));
  return out;
}

export function parseLockfile(text: string): Lockfile {
  const t = text.trimStart();
  let kind: Lockfile["kind"], packages: LockedPackage[];
  if (t.startsWith("{")) {
    let json: Record<string, unknown>;
    try { json = JSON.parse(t); } catch { throw new Error("This JSON file is damaged and can't be read"); }
    if (!json.lockfileVersion && !json.packages) throw new Error("This looks like package.json. Use package-lock.json instead — it lists the exact versions that get installed");
    kind = "npm"; packages = parseNpm(t);
  } else if (/^lockfileVersion:/m.test(t)) { kind = "pnpm"; packages = parsePnpm(t); }
  else if (/yarn lockfile|^__metadata:/m.test(t)) { kind = "yarn"; packages = parseYarn(t); }
  else throw new Error("Not a lockfile. Use package-lock.json, yarn.lock or pnpm-lock.yaml");
  const seen = new Map<string, LockedPackage>();
  for (const p of packages) {
    const key = `${p.name}@${p.version}@${p.outside ?? ""}`;
    const same = seen.get(key);
    seen.set(key, same ? { ...same, direct: same.direct || p.direct, dev: same.dev && p.dev, installScript: same.installScript || p.installScript } : p);
  }
  if (!seen.size) throw new Error("This lockfile doesn't list any packages");
  return { kind, packages: [...seen.values()] };
}

export interface ProjectIssue {
  pkg: LockedPackage;
  kind: "malware" | "lookalike" | "outside" | "vulnerable";
  text: string;
  /** Lowest version that fixes every known vulnerability, when OSV knows one. */
  fixedIn?: string | null;
  ids: string[];
}

export interface ProjectReport {
  kind: Lockfile["kind"];
  total: number;
  issues: ProjectIssue[];
  withScripts: LockedPackage[];
  /** The format doesn't say which packages have install scripts. */
  scriptsUnknown: boolean;
  osvFailed: boolean;
}

const BATCH = 500;
const DETAIL_WORKERS = 8;
const MAX_DETAILS = 400;

type FullVuln = OsvVuln & { affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { type?: string; events?: { introduced?: string; fixed?: string }[] }[] }[] };

async function pool<T>(items: T[], workers: number, work: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(workers, queue.length) }, async () => { while (queue.length) await work(queue.shift()!); }));
}

/** The first fixed release above the installed one, in the range that contains it. */
export function fixFor(v: FullVuln, name: string, version: string): string | null {
  const fixes: string[] = [];
  for (const a of v.affected ?? []) {
    if (a.package?.name !== name) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed && compareVersions(e.fixed, version) > 0) fixes.push(e.fixed);
  }
  return fixes.sort(compareVersions)[0] ?? null;
}

export async function auditProject(lock: Lockfile, onProgress: (text: string) => void): Promise<ProjectReport> {
  const issues: ProjectIssue[] = [];
  const checkable = lock.packages.filter(p => p.version && !p.outside);
  for (const p of lock.packages) if (p.outside) issues.push({ pkg: p, kind: "outside", ids: [], text: `Downloaded from ${p.outside}, not from npm` });

  // ── Known problems ────────────────────────────────────────────────────────
  onProgress(`Checking ${checkable.length} packages for known problems…`);
  let osvFailed = false;
  const found = new Map<LockedPackage, string[]>();
  const batches = Array.from({ length: Math.ceil(checkable.length / BATCH) }, (_, i) => checkable.slice(i * BATCH, (i + 1) * BATCH));
  await pool(batches, 3, async batch => {
    try {
      const res = await fetch("https://api.osv.dev/v1/querybatch", { method: "POST", body: JSON.stringify({ queries: batch.map(p => ({ package: { name: p.name, ecosystem: "npm" }, version: p.version })) }) });
      if (!res.ok) throw new Error(String(res.status));
      const { results } = await res.json() as { results: { vulns?: { id: string }[] }[] };
      results.forEach((r, i) => { if (r.vulns?.length) found.set(batch[i], r.vulns.map(v => v.id)); });
    } catch { osvFailed = true; }
  });
  const details = new Map<string, FullVuln>();
  const ids = [...new Set([...found.values()].flat())].slice(0, MAX_DETAILS);
  if (ids.length) onProgress(`Reading ${ids.length} advisories…`);
  await pool(ids, DETAIL_WORKERS, async id => {
    try { const res = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`); if (res.ok) details.set(id, await res.json()); } catch { /* listed without details */ }
  });
  for (const [pkg, list] of found) {
    const bad = list.filter(id => id.startsWith("MAL-") || (details.has(id) && isMalwareAdvisory(details.get(id)!)));
    if (bad.length) { issues.push({ pkg, kind: "malware", ids: bad, text: "Listed as malware — remove it and change the passwords and tokens on every computer that installed it" }); continue; }
    const fixes = list.map(id => (details.has(id) ? fixFor(details.get(id)!, pkg.name, pkg.version) : null));
    const fixedIn = fixes.every(Boolean) ? (fixes as string[]).sort(compareVersions)[fixes.length - 1] : null;
    issues.push({ pkg, kind: "vulnerable", ids: list, fixedIn, text: `${list.length} known vulnerabilit${list.length === 1 ? "y" : "ies"}${fixedIn ? ` — fixed in ${fixedIn}` : ""}` });
  }

  // ── Look-alike names ──────────────────────────────────────────────────────
  const names = new Map(checkable.map(p => [p.name, p]));
  // Most names are nothing alike; only the close ones cost a request.
  const close = [...names.keys()].filter(n => imitatedPackage(n, 0));
  if (close.length) onProgress("Checking names that resemble popular packages…");
  await pool(close, DETAIL_WORKERS, async name => {
    const original = imitatedPackage(name, await fetchDownloads(name));
    if (original) issues.push({ pkg: names.get(name)!, kind: "lookalike", ids: [], text: `Name is almost identical to the popular package "${original}"` });
  });

  const order = { malware: 0, lookalike: 1, outside: 2, vulnerable: 3 };
  issues.sort((a, b) => order[a.kind] - order[b.kind] || Number(b.pkg.direct) - Number(a.pkg.direct) || b.ids.length - a.ids.length || a.pkg.name.localeCompare(b.pkg.name));
  return {
    kind: lock.kind, total: lock.packages.length, issues, osvFailed,
    withScripts: lock.packages.filter(p => p.installScript).sort((a, b) => a.name.localeCompare(b.name)),
    scriptsUnknown: lock.packages.every(p => p.installScript == null),
  };
}
