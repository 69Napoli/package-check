// Analysis of PyPI packages: source archives (setup.py runs at install) and wheels.

import type { Risk } from "./risk";
import type { PackageFile } from "./tar";
import type { Advisory } from "./registry";
import { CODE_RULES, type CodeRule } from "./rules";
import { POPULAR_PYPI } from "./popularOther";
import { age, BINARY_FILE, conclude, days, list, lookalikeOf, readCode, scanCode, type PackageReport, type Reason } from "./analyze";

const shared = (id: string): CodeRule => CODE_RULES.find(r => r.id === id)!;

export const PYTHON_RULES: CodeRule[] = [
  { ...shared("secrets"), re: /["'`/\\]\.(?:pypirc|git-credentials|netrc|npmrc)\b|["'`/\\]\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws[/\\"' ,]+credentials|\.docker[/\\]config\.json|\.kube[/\\]config|Login Data["']|logins\.json|wallet\.dat|Local Storage[/\\"' ,]+leveldb|\bbrowser_?cookie3?\b/ },
  { ...shared("env-dump"), re: /(?:dict|json\.dumps|str|urlencode)\(\s*(?:dict\(\s*)?os\.environ\s*[,)]/ },
  { ...shared("recon"), re: /\bgethostname\(\)|\bgetuser\(\)|\bgetlogin\(\)|platform\.node\(\)|\bgetfqdn\(\)|\bwhoami\b/ },
  { ...shared("network"), re: /\brequests\.(?:get|post|put|request|Session)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|urllib\.request|http\.client|\bsocket\.socket\s*\(|\bhttpx\.|\baiohttp\.|create_connection\s*\(/ },
  { ...shared("exec"), why: "Starts commands on your computer.", re: /\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput)\s*\(|\bos\.(?:system|popen|startfile|exec[lv]p?e?)\s*\(/ },
  shared("exfil"), shared("catcher"), shared("ip-url"), shared("invisible"), shared("system-files"), shared("persist"),
  { ...shared("offscreen"), re: /\S[ \t]{0,3};?[ \t]{250,}[;\w]/ },
  { id: "decode-run", risk: "critical", title: "Runs code it has just decoded", why: "Decoding hidden text and executing it straight away keeps the real code out of sight.",
    re: /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:\w+\.)*(?:b64decode|b32decode|b85decode|a85decode|decompress|unhexlify|fromhex|loads|Fernet|decrypt|decode)\s*\(|\b(?:exec|eval)\s*\([^\n]{0,60}(?:base64|marshal|zlib|Fernet|fromhex)|__import__\(\s*["'](?:base64|zlib|marshal|codecs)["']\s*\)/ },
  { id: "download-run", risk: "critical", title: "Runs code straight from the internet", why: "Downloads Python code and executes it without saving it, so it can change at any time.",
    re: /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:\w+\.)*\w*(?:urlopen|requests\.get|get)\s*\(\s*["'f]*https?:/ },
  { id: "hidden-shell", risk: "critical", title: "Runs hidden PowerShell", why: "Starts PowerShell with its window hidden or its command encoded — a common way to install malware.",
    re: /powershell[^\n]{0,120}(?:-w(?:indowstyle)?\s+hidden|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}|\biex\b|\biwr\b|Invoke-(?:WebRequest|Expression)|DownloadString)/i },
  { id: "pipe-shell", risk: "high", title: "Runs a script straight from the internet", why: "Downloads a script and hands it to the command line without anyone seeing it.",
    re: /(?:system|popen|Popen|run|call|check_output)\(\s*[^\n]{0,60}\b(?:curl|wget)\b[^\n]{0,200}(?:\|\s*(?:ba|z)?sh\b|&&)/ },
  { id: "reverse-shell", risk: "critical", title: "Opens a remote shell", why: "Connects a command prompt on your computer to somebody else's.",
    re: /socket[\s\S]{0,800}os\.dup2\(\s*\w+\.fileno\(\)[\s\S]{0,400}(?:\/bin\/(?:ba)?sh|pty\.spawn)|\/dev\/tcp\/(?!localhost|127\.)[\w$.{]+\/[\d$]|\bmkfifo\s+\/tmp/ },
  { id: "decoded-command", risk: "critical", title: "Runs a hidden command", why: "The command is stored encoded, so a reader can't see what gets started.",
    re: /(?:os\.system|os\.popen|subprocess\.\w+)\(\s*(?:\[\s*)?(?:\w+\.)*\w*(?:b64|decode|unhexlify|fromhex)\w*\s*\(/ },
  { id: "install-hook", risk: "medium", title: "Replaces the normal install step", why: "Its own code takes over when pip installs the package. Some packages need this to compile something.",
    re: /cmdclass\s*=\s*\{[^}]{0,200}["'](?:install|develop|egg_info)["']/ },
  { id: "eval", risk: "low", title: "Builds code from text", why: "exec and eval have ordinary uses, but can also hide behaviour.", re: /(?:^|[^.\w])(?:exec|eval)\s*\(/ },
  { id: "wipe", risk: "critical", title: "Can delete your home folder", why: "Contains a command that removes the user's files.",
    re: /rm\s+-rf\s+(?:(?:~|\$HOME)\/?(?:\*|["'`;\s]|$)|\/\*|--no-preserve-root)|rmtree\(\s*(?:os\.path\.expanduser\(\s*["']~["']\s*\)|Path\.home\(\))\s*[,)]/ },
];

const PY_FILE = /\.(?:py|pyw|pth|sh|ps1|bat)$/i;
const MAX_FOLLOWED = 25;
const NEW_PACKAGE_DAYS = 365;
const MAX_PTH = 1000;

const stripPython = (src: string) => src.replace(/^[ \t]*#[^\n]*/gm, m => " ".repeat(m.length));
export const normalizePyPI = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");

/** setup.py plus the files of the package it imports. */
function setupFiles(code: Map<string, string>): string[] {
  if (!code.has("setup.py")) return [];
  const seen = new Set(["setup.py"]);
  const queue = ["setup.py"];
  while (queue.length && seen.size < MAX_FOLLOWED) {
    const text = code.get(queue.shift()!) ?? "";
    for (const m of text.matchAll(/^[ \t]*(?:from\s+\.*([\w.]+)\s+import|import\s+([\w.]+))/gm)) {
      const base = (m[1] ?? m[2]).replace(/\./g, "/");
      const file = [`${base}.py`, `${base}/__init__.py`, `src/${base}.py`, `src/${base}/__init__.py`].find(f => code.has(f));
      if (file && !seen.has(file)) { seen.add(file); queue.push(file); }
    }
  }
  return [...seen];
}

export interface PythonInput {
  name: string; version: string; description?: string; files: PackageFile[];
  /** The archive is a wheel: nothing runs until the package is imported. */
  isWheel?: boolean;
  dependencies?: string[]; publisher?: string | null;
  published?: string | null; created?: string | null; previousVersion?: string | null;
  advisories?: Advisory[] | null; yanked?: string | boolean | null; now?: number;
}

export function analyzePython(input: PythonInput): PackageReport {
  const { files, advisories = null } = input;
  const now = input.now ?? Date.now();
  const { code, skipped } = readCode(files, PY_FILE);
  const run = setupFiles(code);
  // .pth lines starting with "import" run every time Python starts.
  const pth = files.filter(f => /\.pth$/i.test(f.name) && /^import[ \t]/m.test(code.get(f.name) ?? "")).map(f => f.name);
  const size = [...code.values()].reduce((n, t) => n + t.length, 0);
  const tiny = code.size <= 8 && size < 40_000;
  // Many setup.py files import their own package just to read its version. In a
  // project of real size that doesn't mean the rest of the module runs.
  const scan = scanCode(code, PYTHON_RULES, new Set([...(tiny ? run : run.slice(0, 1)), ...pth]), stripPython);
  const { hits, obfuscated } = scan;

  const reasons: Reason[] = [];
  let score = 0;
  const add = (points: number, risk: Risk, text: string) => { score += points; reasons.push({ risk, text }); };
  const install = (id: string) => hits.some(h => h.atInstall && h.rule.id === id);
  const at = (id: string) => hits.find(h => h.rule.id === id);
  const online = ["network", "exfil", "catcher", "ip-url"].some(install);

  const known = (advisories ?? []).filter(a => a.malicious);
  if (known.length) add(100, "critical", `Listed as malicious in the OSV database (${list(known.map(k => k.id))})`);

  // Either at install or the moment the package is used: no good reason for these anywhere.
  const always: [string, number, number, string][] = [
    ["hidden-shell", 80, tiny ? 70 : 15, "Runs hidden PowerShell"],
    ["download-run", 80, 70, "Downloads code and runs it straight away"],
    ["reverse-shell", 80, 70, "Opens a remote shell to somebody else"],
    ["invisible", 75, 75, "Hides data in invisible characters"],
    ["wipe", 80, 60, "Can delete your home folder"],
    ["offscreen", 60, 45, "Pushes code off the screen with hundreds of spaces"],
    ["decoded-command", 80, tiny ? 70 : 35, "Runs a command it has just decoded"],
    ["catcher", 75, tiny ? 45 : 15, "Reports to a request-catcher site"],
    ["pipe-shell", 75, 35, "Downloads a script and runs it"],
  ];
  for (const [id, during, otherwise, text] of always) {
    if (install(id)) add(during, "critical", `${text} during install`);
    else if (at(id)) add(otherwise, otherwise >= 60 ? "critical" : otherwise >= 35 ? "high" : "medium", `${text} (${at(id)!.file})`);
  }
  if (install("decode-run")) add(75, "critical", "Decodes hidden code and runs it during install");
  else if (at("decode-run")) add(size < 200_000 ? 45 : 15, size < 200_000 ? "high" : "medium", `Runs code it has just decoded (${at("decode-run")!.file})`);
  if (obfuscated.length) add(obfuscated.some(o => o.atInstall) ? 75 : 45, "high", `Contains scrambled, unreadable code (${list(obfuscated.map(o => o.file), 2)})`);
  if (install("exfil")) add(75, "critical", "Contacts a chat webhook or bot during install");
  else if (at("exfil")) add(tiny ? 45 : 20, tiny ? "high" : "medium", `Sends messages to a chat webhook or bot (${at("exfil")!.file})`);
  if (install("secrets") && online) add(75, "critical", "Looks for saved credentials and goes online during install");
  if (install("env-dump") && online) add(60, "critical", "Collects all environment variables and goes online during install");
  if (install("recon") && online) add(50, "high", "Identifies your computer and goes online during install");
  if (install("network") && install("exec")) add(tiny ? 40 : 10, tiny ? "high" : "low", tiny ? "Goes online and starts other programs during install" : "Goes online and starts other programs during install — normal when it has to fetch or compile something");
  if (tiny && install("network") && install("eval")) add(45, "high", "Goes online and runs code built from text during install");
  if (tiny && install("install-hook") && install("exec") && !install("network")) add(35, "high", "Takes over the install step to start other programs");
  if (install("persist")) add(50, "high", "Sets something to start again later during install");
  if (install("system-files")) add(50, "high", "Reads the list of accounts on your computer during install");
  if (install("ip-url")) add(40, "high", "Contacts a bare IP address during install");
  // Real .pth hooks are a line or two; anything longer is a program hiding in a settings file.
  const longPth = pth.find(f => (code.get(f) ?? "").length > MAX_PTH);
  if (longPth) add(75, "critical", `Hides a program in a file Python loads at every start (${longPth})`);
  else if (pth.length && ["network", "exec", "download-run", "decode-run"].some(id => hits.some(h => pth.includes(h.file) && h.rule.id === id))) add(70, "critical", `Runs code every time Python starts (${pth[0]})`);
  if (tiny && !online) {
    const files = (id: string) => new Set(hits.filter(h => h.rule.id === id).map(h => h.file));
    const net = files("network");
    const both = (id: string) => [...files(id)].find(f => net.has(f));
    if (both("secrets") || both("env-dump")) add(50, "high", `A very small package that reads credentials and goes online (${both("secrets") ?? both("env-dump")})`);
    else if (both("recon")) add(35, "high", `A very small package that identifies your computer and goes online (${both("recon")})`);
    if (at("ip-url") && at("exec")) add(35, "high", `Contacts a bare IP address and starts other programs (${at("ip-url")!.file})`);
  }

  const packageAge = days(input.created, now);
  const versionAge = days(input.published, now);
  const id = normalizePyPI(input.name);
  // PyPI doesn't publish download counts to browsers, so only young packages are suspected.
  const imitates = packageAge != null && packageAge < NEW_PACKAGE_DAYS && !POPULAR_PYPI.includes(id) ? lookalikeOf(id, POPULAR_PYPI) : null;
  if (imitates) add(packageAge! < 90 ? 35 : 20, packageAge! < 90 ? "high" : "medium", `The name is almost identical to the popular package "${imitates}"`);
  if (packageAge != null && packageAge < 30) add(15, "medium", `The package first appeared on PyPI ${age(packageAge)}`);
  else if (versionAge != null && versionAge < 3) add(5, "low", `This version was published ${age(versionAge)} — bad releases are usually caught within a few days`);
  const vulns = (advisories ?? []).filter(a => !a.malicious);
  if (vulns.length) add(15, "medium", `${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"} in this version — a newer one may fix ${vulns.length === 1 ? "it" : "them"}`);
  if (input.yanked) add(20, "medium", `The author withdrew this version${typeof input.yanked === "string" ? `: ${input.yanked.slice(0, 120)}` : ""}`);

  return {
    ecosystem: "pypi", name: input.name, version: input.version, description: input.description ?? "", ...conclude(score, reasons), ...scan,
    installScripts: [
      ...(run.length ? [{ name: "setup.py", command: "python setup.py", files: run }] : []),
      ...(pth.length ? [{ name: "every time Python starts", command: pth.join(", "), files: pth }] : []),
    ],
    binaries: files.filter(f => BINARY_FILE.test(f.name) || /\.pyd$/i.test(f.name)).map(f => f.name),
    imitates, advisories, skipped, dependencies: input.dependencies ?? [],
    files: files.map(f => ({ name: f.name, size: f.size })),
    publisher: input.publisher ?? null, provenance: null, published: input.published ?? null, created: input.created ?? null,
    downloads: null, previousVersion: input.previousVersion ?? null, sources: code,
  };
}
