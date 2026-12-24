// One interface over the three stores the analyzer reads: npm, PyPI and the
// Visual Studio Marketplace. All of them can be called straight from a browser.

import { readZip } from "./zip";
import { addedDependencies, analyzePackage, type Ecosystem, type PackageReport } from "./analyze";
import { analyzePython, normalizePyPI } from "./python";
import { compareVersions, fetchAdvisories, fetchCreated, fetchDoc, fetchDownloads, fetchTarball, MAX_ARCHIVE, parseSpec, previousVersion, resolveVersion } from "./registry";
import { readTgz, type PackageFile } from "./tar";
import { analyzeVscode } from "./vscode";

export interface Target { ecosystem: Ecosystem; name: string; version: string | null }

export interface LoadedPackage {
  ecosystem: Ecosystem;
  name: string;
  /** Newest first. */
  versions: string[];
  /** The version that was asked for, or the latest. */
  version: string;
  previousOf: (version: string) => string | null;
  /** `lookups: false` leaves out OSV. */
  analyze: (version: string, options?: { lookups?: boolean }) => Promise<PackageReport>;
}

const MAX_NEW_DEPENDENCIES = 5;
const MAX_UNPACKED = 300 * 1024 * 1024;
const PY_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
const VS_NAME = /^[A-Za-z0-9][\w-]*\.[A-Za-z0-9][\w-]*$/;
const VERSION = /^[\w.+!-]{1,64}$/;

/** Reads a name, install command or store link. A link or command overrides the chosen store. */
export function parseTarget(raw: string, chosen: Ecosystem): Target | null {
  const s = raw.trim();
  const clean = (ecosystem: Ecosystem, name: string, version: string | undefined, pattern: RegExp): Target | null =>
    pattern.test(name) && (!version || VERSION.test(version)) ? { ecosystem, name, version: version ?? null } : null;

  const pyLink = s.match(/pypi\.org\/project\/([^/\s?#]+)(?:\/([^/\s?#]+))?/i);
  if (pyLink) return clean("pypi", pyLink[1], pyLink[2], PY_NAME);
  const vsLink = s.match(/marketplace\.visualstudio\.com\/items\?(?:[^\s#]*&)?itemName=([\w.-]+)/i) ?? s.match(/open-vsx\.org\/extension\/([\w-]+\/[\w-]+)/i);
  if (vsLink) return clean("vscode", vsLink[1].replace("/", "."), undefined, VS_NAME);
  const pip = s.match(/^(?:(?:python3?|py)\s+-m\s+)?(?:pip3?|pipx|uv(?:\s+pip)?|poetry)\s+(?:install|add)\s+(?:-{1,2}[\w-]+\s+)*(\S+)/i);
  const code = s.match(/^(?:code|cursor|codium)\s+--install-extension\s+(\S+)/i) ?? s.match(/^ext\s+install\s+(\S+)/i);
  if (/npmjs\.com\/package\//i.test(s) || /^(?:npm|yarn|pnpm|npx)\s/i.test(s) || (chosen === "npm" && !pip && !code)) {
    const spec = parseSpec(s);
    return spec && { ecosystem: "npm", ...spec };
  }
  if (code || (chosen === "vscode" && !pip)) {
    const [name, version] = (code ? code[1] : s).split("@");
    return clean("vscode", name, version, VS_NAME);
  }
  const m = (pip ? pip[1] : s).replace(/^["']|["']$/g, "").match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@|\s)\s*([\w.+!-]+))?$/);
  return m && clean("pypi", m[1], m[2], PY_NAME);
}

async function download(url: string, allowed: RegExp): Promise<Uint8Array> {
  const u = new URL(url);
  if (u.protocol !== "https:" || !allowed.test(u.hostname)) throw new Error("The download is hosted somewhere unexpected");
  const res = await fetch(u);
  if (!res.ok) throw new Error(`Couldn't download the package (${res.status})`);
  if (Number(res.headers.get("content-length") ?? 0) > MAX_ARCHIVE) throw new Error("The package is larger than 60 MB");
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > MAX_ARCHIVE) throw new Error("The package is larger than 60 MB");
  return buf;
}

async function unzip(buf: Uint8Array): Promise<PackageFile[]> {
  const entries = readZip(buf);
  if (entries.reduce((n, e) => n + e.size, 0) > MAX_UNPACKED) throw new Error("The package unpacks to more than 300 MB");
  const out: PackageFile[] = [];
  // Pictures and compiled files are only listed; reading them would cost memory for nothing.
  for (const e of entries) out.push({ name: e.name, size: e.size, data: /\.(?:[cm]?[jt]sx?|json|pyw?|pth|sh|ps1|bat|cmd)$|METADATA$|PKG-INFO$/i.test(e.name) && e.size < 8 * 1024 * 1024 ? await e.read() : new Uint8Array(0) });
  return out;
}

// ── npm ─────────────────────────────────────────────────────────────────────

async function loadNpm(name: string, wanted: string | null): Promise<LoadedPackage> {
  const doc = await fetchDoc(name);
  return {
    ecosystem: "npm", name: doc.name, version: resolveVersion(doc, wanted),
    versions: Object.keys(doc.versions).sort((a, b) => compareVersions(b, a)),
    previousOf: v => previousVersion(doc, v),
    analyze: async (version, { lookups = true } = {}) => {
      const manifest = doc.versions[version];
      const before = previousVersion(doc, version);
      const previous = before ? doc.versions[before] : null;
      const [tgz, downloads, advisories, newDependencies] = await Promise.all([
        fetchTarball(manifest), fetchDownloads(doc.name), lookups ? fetchAdvisories(doc.name, version) : [],
        Promise.all(addedDependencies(manifest, previous).slice(0, MAX_NEW_DEPENDENCIES).map(async n => ({ name: n, created: await fetchCreated(n) }))),
      ]);
      return analyzePackage({ manifest, previous, downloads, advisories, newDependencies, files: await readTgz(tgz), published: doc.time?.[version], created: doc.time?.created });
    },
  };
}

// ── PyPI ────────────────────────────────────────────────────────────────────

interface PyFile { url: string; packagetype: string; filename: string; upload_time_iso_8601: string; yanked?: boolean; yanked_reason?: string | null }
interface PyDoc { info: { name: string; version: string; summary?: string; author?: string; maintainer?: string; requires_dist?: string[] | null }; releases: Record<string, PyFile[]> }

async function loadPyPI(name: string, wanted: string | null): Promise<LoadedPackage> {
  const res = await fetch(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  if (res.status === 404) throw new Error(`There is no package called "${name}" on PyPI`);
  if (!res.ok) throw new Error(`PyPI answered ${res.status}`);
  const doc = await res.json() as PyDoc;
  const uploaded = (v: string) => doc.releases[v]?.map(f => f.upload_time_iso_8601).sort()[0] ?? null;
  // Python version numbers have their own ordering rules; upload time gives the same answer in practice.
  const versions = Object.keys(doc.releases).filter(v => doc.releases[v].length).sort((a, b) => uploaded(b)!.localeCompare(uploaded(a)!));
  if (!versions.length) throw new Error(`"${name}" has no files on PyPI`);
  const version = wanted ?? (doc.releases[doc.info.version]?.length ? doc.info.version : versions[0]);
  if (!doc.releases[version]?.length) throw new Error(`${doc.info.name} has no version "${wanted}"`);
  const previousOf = (v: string) => versions[versions.indexOf(v) + 1] ?? null;
  return {
    ecosystem: "pypi", name: doc.info.name, version, versions, previousOf,
    analyze: async (v, { lookups = true } = {}) => {
      const files = doc.releases[v];
      const usable = (f: PyFile) => /\.(?:tar\.gz|tgz|zip|whl)$/i.test(f.filename);
      // The source archive is the one whose setup.py runs on the user's computer.
      const pick = files.find(f => f.packagetype === "sdist" && usable(f)) ?? files.find(f => f.packagetype === "bdist_wheel");
      if (!pick) throw new Error("This version has no source archive or wheel to read");
      const [buf, advisories] = await Promise.all([download(pick.url, /^files\.pythonhosted\.org$/), lookups ? fetchAdvisories(normalizePyPI(doc.info.name), v, "PyPI") : []]);
      const isWheel = /\.whl$/i.test(pick.filename);
      const unpacked = /\.(?:whl|zip)$/i.test(pick.filename) ? await unzip(buf) : await readTgz(buf);
      const content = isWheel || !/\.zip$/i.test(pick.filename) ? unpacked : unpacked.map(f => ({ ...f, name: f.name.replace(/^[^/]+\//, "") }));
      return analyzePython({
        name: doc.info.name, version: v, description: doc.info.summary, files: content, isWheel, advisories,
        dependencies: v === doc.info.version ? [...new Set((doc.info.requires_dist ?? []).filter(d => !/;.*\bextra\b/.test(d)).map(d => d.match(/^[\w.-]+/)?.[0] ?? d))] : [],
        publisher: doc.info.author || doc.info.maintainer || null, published: uploaded(v), created: uploaded(versions[versions.length - 1]),
        previousVersion: previousOf(v), yanked: files.every(f => f.yanked) ? files[0].yanked_reason || true : null,
      });
    },
  };
}

// ── VS Code ─────────────────────────────────────────────────────────────────

interface VsVersion { version: string; lastUpdated: string; targetPlatform?: string }
interface VsExtension { extensionName: string; displayName?: string; shortDescription?: string; publishedDate?: string; publisher: { publisherName: string; displayName?: string; isDomainVerified?: boolean }; versions: VsVersion[]; statistics?: { statisticName: string; value: number }[] }

const VS_FLAGS = 0x1 | 0x80 | 0x100; // all versions, asset address, statistics

async function loadVscode(name: string, wanted: string | null): Promise<LoadedPackage> {
  const res = await fetch("https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery", {
    method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json;api-version=7.2-preview.1" },
    body: JSON.stringify({ filters: [{ criteria: [{ filterType: 7, value: name }] }], flags: VS_FLAGS }),
  });
  if (!res.ok) throw new Error(`The VS Code Marketplace answered ${res.status}`);
  const ext = (await res.json()).results?.[0]?.extensions?.[0] as VsExtension | undefined;
  if (!ext) throw new Error(`There is no extension called "${name}" in the VS Code Marketplace. Use its full name: publisher.extension`);
  const byVersion = new Map<string, VsVersion>();
  for (const v of ext.versions) if (!byVersion.has(v.version) || !v.targetPlatform) byVersion.set(v.version, v);
  const versions = [...byVersion.keys()];
  const version = wanted ?? versions[0];
  if (!byVersion.has(version)) throw new Error(`${name} has no version "${wanted}"`);
  const { publisherName, displayName, isDomainVerified } = ext.publisher;
  const id = `${publisherName}.${ext.extensionName}`;
  const previousOf = (v: string) => versions[versions.indexOf(v) + 1] ?? null;
  return {
    ecosystem: "vscode", name: id, version, versions, previousOf,
    analyze: async v => {
      const entry = byVersion.get(v)!;
      const url = `https://marketplace.visualstudio.com/_apis/public/gallery/publishers/${publisherName}/vsextensions/${ext.extensionName}/${v}/vspackage${entry.targetPlatform ? `?targetPlatform=${entry.targetPlatform}` : ""}`;
      const buf = await download(url, /^marketplace\.visualstudio\.com$/);
      return analyzeVscode({
        name: id, version: v, displayName: ext.displayName, description: ext.shortDescription, files: await unzip(buf),
        publisher: displayName ?? publisherName, verified: !!isDomainVerified,
        installs: ext.statistics?.find(s => s.statisticName === "install")?.value ?? null,
        published: entry.lastUpdated, created: ext.publishedDate, previousVersion: previousOf(v),
      });
    },
  };
}

export function loadPackage(t: Target): Promise<LoadedPackage> {
  return t.ecosystem === "npm" ? loadNpm(t.name, t.version) : t.ecosystem === "pypi" ? loadPyPI(t.name, t.version) : loadVscode(t.name, t.version);
}
