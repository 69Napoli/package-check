// Talks to the public npm registry and to OSV (known vulnerabilities and
// confirmed malicious packages). Both allow requests from any site, so the
// lookup goes straight from the visitor's browser.

export interface Manifest {
  name: string;
  version: string;
  description?: string;
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  bin?: string | Record<string, string>;
  license?: string | { type?: string };
  homepage?: string;
  repository?: string | { url?: string };
  deprecated?: string | boolean;
  dist: { tarball: string; unpackedSize?: number; fileCount?: number; attestations?: unknown };
  _npmUser?: { name?: string; trustedPublisher?: unknown };
}

export interface PackageDoc {
  name: string;
  "dist-tags": Record<string, string>;
  versions: Record<string, Manifest>;
  time: Record<string, string>;
  maintainers?: { name: string }[];
}

export interface Advisory { id: string; summary: string; malicious: boolean }

const REGISTRY = "https://registry.npmjs.org";
const NAME_RE = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-zA-Z0-9~_-][a-zA-Z0-9._~-]*$/;
export const MAX_ARCHIVE = 60 * 1024 * 1024;

export interface PackageSpec { name: string; version: string | null }

/** Accepts "axios", "axios@1.7.0", "npm i @scope/pkg" or an npmjs.com link. */
export function parseSpec(raw: string): PackageSpec | null {
  let s = raw.trim();
  const link = s.match(/npmjs\.com\/package\/((?:@[^/\s]+\/)?[^/\s?#]+)(?:\/v\/([^/\s?#]+))?/i);
  if (link) return NAME_RE.test(decodeURIComponent(link[1])) ? { name: decodeURIComponent(link[1]), version: link[2] ?? null } : null;
  s = s.replace(/^(?:npm\s+(?:i|install|add)|yarn\s+add|pnpm\s+(?:add|i|install)|npx)\s+(?:-{1,2}[\w-]+\s+)*/i, "").split(/\s+/)[0];
  const m = s.match(/^((?:@[^/@\s]+\/)?[^/@\s]+)(?:@([^\s]+))?$/);
  if (!m || m[1].length > 214 || !NAME_RE.test(m[1])) return null;
  return { name: m[1], version: m[2] ?? null };
}

const encodeName = (name: string) => name.replace("/", "%2f");

export async function fetchDoc(name: string): Promise<PackageDoc> {
  const res = await fetch(`${REGISTRY}/${encodeName(name)}`);
  if (res.status === 404) throw new Error(`There is no package called "${name}" on npm`);
  if (!res.ok) throw new Error(`The npm registry answered ${res.status}`);
  const doc = await res.json() as PackageDoc;
  if (!doc.versions || !Object.keys(doc.versions).length) throw new Error(`"${name}" has been unpublished from npm`);
  return doc;
}

export function resolveVersion(doc: PackageDoc, wanted: string | null): string {
  const v = wanted ? doc["dist-tags"][wanted] ?? wanted.replace(/^[v^~=]+/, "") : doc["dist-tags"].latest;
  if (!v || !doc.versions[v]) throw new Error(`${doc.name} has no version "${wanted ?? "latest"}"`);
  return v;
}

export async function fetchTarball(manifest: Manifest): Promise<Uint8Array> {
  const url = new URL(manifest.dist.tarball);
  if (url.hostname !== "registry.npmjs.org") throw new Error("The package is not hosted on npm");
  url.protocol = "https:";
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Couldn't download the package (${res.status})`);
  if (Number(res.headers.get("content-length") ?? 0) > MAX_ARCHIVE) throw new Error("The package is larger than 60 MB");
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > MAX_ARCHIVE) throw new Error("The package is larger than 60 MB");
  return buf;
}

/** Weekly downloads, or null when npm doesn't say. */
export async function fetchDownloads(name: string): Promise<number | null> {
  try {
    const res = await fetch(`https://api.npmjs.org/downloads/point/last-week/${name}`);
    return res.ok ? (await res.json()).downloads ?? null : null;
  } catch { return null; }
}

export interface OsvVuln { id: string; summary?: string; details?: string; aliases?: string[]; database_specific?: { cwe_ids?: string[] } }

export function isMalwareAdvisory(v: OsvVuln): boolean {
  if (v.id.startsWith("MAL-") || v.database_specific?.cwe_ids?.includes("CWE-506")) return true;
  return /\bmalware\b|considered malicious/i.test(`${v.summary ?? ""} ${(v.details ?? "").slice(0, 200)}`);
}

/** Known problems with this exact version. null means the lookup failed, not that it's clean. */
export async function fetchAdvisories(name: string, version: string, ecosystem: "npm" | "PyPI" = "npm"): Promise<Advisory[] | null> {
  try {
    const res = await fetch("https://api.osv.dev/v1/query", { method: "POST", body: JSON.stringify({ package: { name, ecosystem }, version }) });
    if (!res.ok) return null;
    const vulns = ((await res.json()).vulns ?? []) as OsvVuln[];
    return vulns.map(v => ({ id: v.id, summary: v.summary ?? v.details?.split("\n")[0].slice(0, 160) ?? v.id, malicious: isMalwareAdvisory(v) }));
  } catch { return null; }
}

function parts(v: string): { nums: number[]; pre: boolean } {
  const [core, pre] = v.split("+")[0].split(/-(.*)/s);
  return { nums: core.split(".").map(n => parseInt(n, 10) || 0), pre: pre != null };
}

export function compareVersions(a: string, b: string): number {
  const x = parts(a), y = parts(b);
  for (let i = 0; i < 3; i++) if ((x.nums[i] ?? 0) !== (y.nums[i] ?? 0)) return (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
  return Number(y.pre) - Number(x.pre);
}

/** The release just below this one — skipping pre-releases unless this is one itself. */
export function previousVersion(doc: PackageDoc, version: string): string | null {
  const isPre = parts(version).pre;
  const lower = Object.keys(doc.versions)
    .filter(v => v !== version && compareVersions(v, version) < 0 && (isPre || !parts(v).pre))
    .sort(compareVersions);
  return lower.length ? lower[lower.length - 1] : null;
}

/** When a package first appeared on npm; null if it can't be found out. */
export async function fetchCreated(name: string): Promise<string | null> {
  try { return (await fetchDoc(name)).time?.created ?? null; } catch { return null; }
}
