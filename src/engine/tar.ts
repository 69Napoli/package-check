// Reads an npm package (.tgz) in memory. Nothing touches the disk and no
// install script runs — entries are just byte ranges of the unpacked archive.

export interface PackageFile { name: string; size: number; data: Uint8Array }

const MAX_UNPACKED = 300 * 1024 * 1024;
const BLOCK = 512;

async function gunzip(data: Uint8Array): Promise<Uint8Array> {
  const reader = new Blob([data as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_UNPACKED) { reader.cancel().catch(() => {}); throw new Error("The package unpacks to more than 300 MB"); }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

const decoder = new TextDecoder();
const field = (b: Uint8Array, from: number, len: number) => decoder.decode(b.subarray(from, from + len)).replace(/\0[\s\S]*$/, "").trim();

/** The "path" record of a pax header, which carries names longer than 100 characters. */
function paxPath(data: Uint8Array): string | null {
  const m = decoder.decode(data).match(/(?:^|\n)\d+ path=([^\n]+)\n/);
  return m ? m[1] : null;
}

export async function readTgz(tgz: Uint8Array): Promise<PackageFile[]> {
  if (tgz[0] !== 0x1f || tgz[1] !== 0x8b) throw new Error("Not an npm package (.tgz)");
  const tar = await gunzip(tgz);
  const files: PackageFile[] = [];
  let longName: string | null = null;

  for (let p = 0; p + BLOCK <= tar.length;) {
    const head = tar.subarray(p, p + BLOCK);
    if (head.every(x => x === 0)) break;
    const size = parseInt(field(head, 124, 12), 8) || 0;
    const type = String.fromCharCode(head[156]);
    const data = tar.subarray(p + BLOCK, p + BLOCK + size);
    p += BLOCK + Math.ceil(size / BLOCK) * BLOCK;

    if (type === "x") { longName = paxPath(data) ?? longName; continue; }
    if (type === "L") { longName = decoder.decode(data).replace(/\0[\s\S]*$/, ""); continue; }
    if (type !== "0" && type !== "\0") { longName = null; continue; }

    const prefix = field(head, 345, 155);
    const full = longName ?? (prefix ? `${prefix}/` : "") + field(head, 0, 100);
    longName = null;
    // Everything sits in one top folder, usually "package/".
    files.push({ name: full.replace(/^\.?\/?[^/]+\//, ""), size, data });
  }
  if (!files.length) throw new Error("The package is empty");
  return files;
}
