// Built from src/ with `pnpm build`. Do not edit.
"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// src/index.ts
var import_node_fs = __toESM(require("node:fs"), 1);
var import_node_path = __toESM(require("node:path"), 1);

// src/engine/registry.ts
var REGISTRY = "https://registry.npmjs.org";
var MAX_ARCHIVE = 60 * 1024 * 1024;
var encodeName = (name) => name.replace("/", "%2f");
async function fetchDoc(name) {
  const res = await fetch(`${REGISTRY}/${encodeName(name)}`);
  if (res.status === 404) throw new Error(`There is no package called "${name}" on npm`);
  if (!res.ok) throw new Error(`The npm registry answered ${res.status}`);
  const doc = await res.json();
  if (!doc.versions || !Object.keys(doc.versions).length) throw new Error(`"${name}" has been unpublished from npm`);
  return doc;
}
function resolveVersion(doc, wanted) {
  const v = wanted ? doc["dist-tags"][wanted] ?? wanted.replace(/^[v^~=]+/, "") : doc["dist-tags"].latest;
  if (!v || !doc.versions[v]) throw new Error(`${doc.name} has no version "${wanted ?? "latest"}"`);
  return v;
}
async function fetchTarball(manifest) {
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
async function fetchDownloads(name) {
  try {
    const res = await fetch(`https://api.npmjs.org/downloads/point/last-week/${name}`);
    return res.ok ? (await res.json()).downloads ?? null : null;
  } catch {
    return null;
  }
}
function isMalwareAdvisory(v) {
  if (v.id.startsWith("MAL-") || v.database_specific?.cwe_ids?.includes("CWE-506")) return true;
  return /\bmalware\b|considered malicious/i.test(`${v.summary ?? ""} ${(v.details ?? "").slice(0, 200)}`);
}
async function fetchAdvisories(name, version, ecosystem = "npm") {
  try {
    const res = await fetch("https://api.osv.dev/v1/query", { method: "POST", body: JSON.stringify({ package: { name, ecosystem }, version }) });
    if (!res.ok) return null;
    const vulns = (await res.json()).vulns ?? [];
    return vulns.map((v) => ({ id: v.id, summary: v.summary ?? v.details?.split("\n")[0].slice(0, 160) ?? v.id, malicious: isMalwareAdvisory(v) }));
  } catch {
    return null;
  }
}
function parts(v) {
  const [core, pre] = v.split("+")[0].split(/-(.*)/s);
  return { nums: core.split(".").map((n) => parseInt(n, 10) || 0), pre: pre != null };
}
function compareVersions(a, b) {
  const x = parts(a), y = parts(b);
  for (let i = 0; i < 3; i++) if ((x.nums[i] ?? 0) !== (y.nums[i] ?? 0)) return (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
  return Number(y.pre) - Number(x.pre);
}
function previousVersion(doc, version) {
  const isPre = parts(version).pre;
  const lower = Object.keys(doc.versions).filter((v) => v !== version && compareVersions(v, version) < 0 && (isPre || !parts(v).pre)).sort(compareVersions);
  return lower.length ? lower[lower.length - 1] : null;
}
async function fetchCreated(name) {
  try {
    return (await fetchDoc(name)).time?.created ?? null;
  } catch {
    return null;
  }
}

// src/engine/rules.ts
var CODE_RULES = [
  {
    id: "secrets",
    risk: "high",
    title: "Looks for saved credentials",
    why: "Refers to files that hold keys and passwords: SSH keys, .npmrc tokens, cloud credentials, browser logins or wallets.",
    re: /["'`/\\]\.(?:npmrc|git-credentials|netrc|pypirc)\b|["'`/\\]\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws[/\\"'`, ]+credentials|\.docker[/\\]config\.json|\.kube[/\\]config|Login Data["'`]|logins\.json|wallet\.dat|\.config[/\\]solana|trufflehog/
  },
  {
    id: "tokens",
    risk: "medium",
    title: "Reads access tokens",
    why: "Names publishing or cloud tokens such as NPM_TOKEN, GITHUB_TOKEN or AWS_SECRET_ACCESS_KEY.",
    re: /\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|DISCORD_TOKEN)\b/
  },
  {
    id: "env-dump",
    risk: "medium",
    title: "Collects all environment variables",
    why: "Environment variables often hold passwords and tokens. Taking all of them at once is rarely needed.",
    re: /JSON\.stringify\(\s*process\.env\s*[,)]|Object\.(?:entries|values)\(\s*process\.env\s*\)/
  },
  {
    id: "recon",
    risk: "low",
    title: "Identifies the computer",
    why: "Reads the computer name, user name or network addresses.",
    re: /\.hostname\(\)|\.userInfo\(\)|\.networkInterfaces\(\)|\bwhoami\b/
  },
  {
    id: "network",
    risk: "low",
    title: "Connects to the internet",
    why: "Normal for many packages; it matters when it happens during install or next to credentials.",
    re: /(?:require\(\s*|from\s*|import\(\s*)["'](?:node:)?(?:https?|net|tls|dgram|dns|axios|node-fetch|request|got|undici|ws)["']|\bfetch\s*\(\s*["'`\w]|new\s+XMLHttpRequest/
  },
  {
    id: "exec",
    risk: "medium",
    title: "Runs other programs",
    why: "Uses child_process to start commands on your computer.",
    re: /["'](?:node:)?child_process["']/
  },
  {
    id: "exfil",
    risk: "high",
    title: "Mentions a data drop-off point",
    why: "Chat webhooks, Telegram bots and temporary tunnels are where stolen data is often sent.",
    re: /discord(?:app)?\.com\/api\/webhooks\/\d|api\.telegram\.org\/bot|\.ngrok(?:-free)?\.(?:io|app)|\.trycloudflare\.com/
  },
  {
    id: "catcher",
    risk: "high",
    title: "Reports to a request-catcher site",
    why: "These sites exist to record incoming requests. Attackers and testers use them to collect data from other people's computers.",
    re: /webhook\.site|\.pipedream\.net|\.oast\.(?:fun|pro|live|site|online|me)\b|\.burpcollaborator\.net|\.oastify\.com|requestbin\.|\.requestrepo\.com|\.dnslog\.|\.canarytokens\.com|\.beeceptor\.com|\.interact\.sh|bin\.graversen\.io/
  },
  {
    id: "ip-url",
    risk: "medium",
    title: "Contacts a bare IP address",
    why: "Real services use a domain name; a raw public IP address is common in malware.",
    re: /\bhttps?:\/\/(?!127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1|8\.8\.|1\.2\.3\.4|255\.)(?:\d{1,3}\.){3}\d{1,3}\b/
  },
  {
    id: "decode-run",
    risk: "critical",
    title: "Runs code it has just decoded",
    why: "Decoding hidden text and executing it straight away keeps the real code out of sight.",
    re: /\b(?:eval|Function)\s*\(\s*(?:\(?\s*)?(?:atob\s*\(|Buffer\.from\s*\(|unescape\s*\(|decodeURIComponent\s*\(\s*(?:atob|escape)|String\.fromCharCode\s*\(|require\(\s*["'](?:node:)?zlib)/
  },
  {
    id: "eval",
    risk: "low",
    title: "Builds code from text",
    why: "eval and new Function are common in compilers and template engines, but can also hide behaviour.",
    re: /\beval\s*\(\s*[^)\s]|\bnew\s+Function\s*\(/
  },
  {
    id: "invisible",
    risk: "critical",
    title: "Hides data in invisible characters",
    why: "Long runs of invisible Unicode characters have been used to smuggle code past reviewers.",
    re: /[\uFE00-\uFE0F]{16,}|(?:\uDB40[\uDC00-\uDDEF]){16,}/
  },
  {
    id: "offscreen",
    risk: "high",
    title: "Pushes code off the screen",
    why: "Hundreds of spaces before a statement hide it from anyone scrolling through the file.",
    re: /[;})][ \t]{250,}[^\s/*]/
  },
  {
    id: "spread",
    risk: "high",
    title: "Publishes packages or edits workflows",
    why: "Self-spreading npm worms publish themselves with stolen tokens and add GitHub workflow files.",
    re: /npm\s+publish\b|["'`]publish["'`]\s*,\s*["'`]--|\/user\/repos\?|registry\.npmjs\.org\/-\/(?:whoami|npm\/v1\/tokens)/
  },
  {
    id: "persist",
    risk: "high",
    title: "Sets itself to start again later",
    why: "Writes to places that run programs at login: crontab, LaunchAgents, the Startup folder or shell profiles.",
    re: /\bcrontab\s+-|LaunchAgents|Start Menu[/\\]+Programs[/\\]+Startup|schtasks\s+\/create|CurrentVersion[/\\]+Run\b|systemctl\s+(?:--user\s+)?enable/i
  },
  {
    id: "system-files",
    risk: "high",
    title: "Reads system account files",
    why: "/etc/passwd and /etc/shadow list the accounts on a computer. A package has no use for them.",
    re: /\/etc\/(?:passwd|shadow)\b/
  },
  {
    id: "reverse-shell",
    risk: "critical",
    title: "Opens a remote shell",
    why: "Connects a command prompt on your computer to somebody else's.",
    re: /\/dev\/tcp\/(?!localhost|127\.)[\w$.{]+\/[\d$]|\bnc\s+(?:-\w+\s+)*-e\b|(?:net\.Socket|net\.connect|createConnection)[\s\S]{0,600}?spawn\(\s*["'`](?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?|powershell)|\bmkfifo\s+\/tmp|\bbash\s+-i\s*[&|>\d]|spawn\(\s*["'`](?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?)["'`][\s\S]{0,600}?\.pipe\(\s*\w+\.stdin/
  },
  {
    id: "pipe-shell",
    risk: "high",
    title: "Runs a script straight from the internet",
    why: "Downloads a script and hands it to the command line without anyone seeing it.",
    re: /\b(?:exec|execSync|spawn|spawnSync)\(\s*["'`][^\n]{0,80}\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:ba|z)?sh\b/
  },
  {
    id: "hidden-names",
    risk: "high",
    title: "Hides the names of what it uses",
    why: "Module names and commands are stored encoded, so a reader can't see what gets loaded.",
    re: /require\(\s*(?:Buffer\.from\(\s*["'][0-9a-fA-F+/=]+["']\s*,|atob\()/
  },
  {
    id: "xor-text",
    risk: "low",
    title: "Unscrambles text as it runs",
    why: "Normal in encryption libraries; in an install script it usually hides addresses and commands.",
    re: /String\.fromCharCode\(\s*\w+(?:\[\w+\]|\.charCodeAt\(\w+\))\s*\^/
  },
  {
    id: "detached",
    risk: "medium",
    title: "Leaves a program running in the background",
    why: "Starts a process that keeps going after the install has finished, with its output hidden.",
    re: /detached\s*:\s*(?:true|!0)/
  },
  {
    id: "runtime",
    risk: "medium",
    title: "Installs another JavaScript runtime",
    why: "Recent npm worms download Bun and run their code in it, out of sight of tools that watch Node.",
    re: /bun\.sh\/install/
  },
  {
    id: "wipe",
    risk: "critical",
    title: "Can delete your home folder",
    why: "Contains a command that removes the user's files.",
    re: /rm\s+-rf\s+(?:(?:~|\$HOME)\/?(?:\*|["'`;\s]|$)|\/\*|--no-preserve-root)|(?:rmSync|rmdirSync|rimraf(?:\.sync)?)\s*\(\s*(?:os\.)?homedir\(\)\s*[,)]/
  }
];
var SCRIPT_RULES = [
  { re: /\b(?:curl|wget)\b[^|;&]*(?:\|\s*(?:ba|z)?sh\b|-o\s|\s-O\b)|\b(?:iwr|irm|invoke-webrequest|downloadstring|bitsadmin|certutil)\b/i, risk: "critical", text: "downloads something and runs it" },
  { re: /\bnode\s+(?:-e|--eval|-p)\b.{80,}/i, risk: "high", text: "runs a block of code written straight into the script" },
  { re: /powershell|\bmshta\b|\bbase64\s+(?:-d|--decode)\b|\/dev\/tcp\//i, risk: "critical", text: "starts PowerShell or decodes hidden commands" },
  { re: /\bmkfifo\b|\bbash\s+-i\b|\bnc\s+(?:-\w+\s+)*[\w.-]+\s+\d+/, risk: "critical", text: "opens a remote shell to somebody else" },
  { re: /\/etc\/(?:passwd|shadow)\b/, risk: "critical", text: "reads the list of accounts on your computer" },
  { re: /\b(?:curl|wget)\b.*(?:\s(?:-d|-F|-T|--data\S*|--form\S*|--upload-file)\s|\s-X\s*POST)/i, risk: "critical", text: "sends data from your computer over the network" },
  { re: /\b(?:curl|wget)\s/i, risk: "high", text: "contacts a server directly from the command line" },
  { re: /\b(?:curl|wget|nslookup|ping)\b.*(?:\$\(|`|whoami|hostname|%USERNAME%)/i, risk: "critical", text: "sends details about your computer over the network" }
];

// src/engine/popular.ts
var POPULAR = "semver minimatch ansi-styles debug brace-expansion lru-cache commander ms string-width picomatch strip-ansi ansi-regex supports-color tslib @types/node chalk wrap-ansi emoji-regex balanced-match type-fest ajv glob eslint-visitor-keys undici-types escape-string-regexp readable-stream react-is source-map which json-schema-traverse entities p-limit color-name zod ignore color-convert safe-buffer typescript iconv-lite esbuild yallist glob-parent find-up isexe mime-db postcss path-key locate-path p-locate has-flag ws mime-types signal-exit js-yaml @babel/parser @esbuild/linux-x64 nanoid magic-string yargs-parser agent-base yargs https-proxy-agent uuid @babel/types @jridgewell/trace-mapping string_decoder argparse isarray content-type cliui js-tokens cross-spawn @babel/helper-validator-identifier is-fullwidth-code-point @babel/code-frame @jridgewell/sourcemap-codec whatwg-url shebang-regex picocolors undici webidl-conversions acorn shebang-command pnpm cookie hasown tr46 detect-libc @babel/helper-string-parser path-to-regexp globals @types/estree yaml json5 minipass resolve-from function-bind pretty-format @babel/generator source-map-js resolve fast-deep-equal convert-source-map tinyglobby es-module-lexer negotiator path-exists inherits fs-extra estree-walker graceful-fs @jridgewell/resolve-uri get-intrinsic @babel/traverse es-errors fdir @babel/runtime caniuse-lite has-symbols gopd estraverse chokidar @jridgewell/gen-mapping node-fetch statuses escalade punycode is-stream strip-json-comments get-stream @babel/template readdirp es-define-property scheduler vite math-intrinsics electron-to-chromium get-proto dotenv call-bind-apply-helpers dunder-proto browserslist path-scurry yocto-queue node-releases eslint-scope y18n @oxc-project/types onetime qs @babel/core react jiti update-browserslist-db side-channel baseline-browser-mapping is-glob @babel/helper-compilation-targets @babel/helpers @babel/helper-module-imports @babel/compat-data @babel/helper-module-transforms lightningcss camelcase buffer csstype parse5 safer-buffer react-dom object-inspect @babel/helper-globals jsesc http-errors @babel/helper-validator-option side-channel-list once tinyexec execa jose base64-js @typescript-eslint/types call-bound encodeurl form-data object-assign aria-query minimist has-tostringtag @radix-ui/react-slot side-channel-weakmap accepts @typescript-eslint/typescript-estree @typescript-eslint/visitor-keys @rolldown/pluginutils fast-uri require-from-string @types/react open is-number type-is side-channel-map depd keyv is-core-module content-disposition finalhandler fill-range espree util-deprecate lightningcss-linux-x64-gnu get-caller-file ini universalify @opentelemetry/core braces on-finished @babel/helper-plugin-utils @jridgewell/remapping @typescript-eslint/scope-manager npm-run-path fresh send to-regex-range serve-static es-set-tostringtag media-typer raw-body chai mime fast-json-stable-stringify @vitest/spy human-signals rimraf ipaddr.js strip-bom micromatch whatwg-mimetype @radix-ui/react-primitive flatted gensync cookie-signature is-wsl @eslint-community/eslint-utils esutils fast-glob uri-js eslint imurmurhash http-proxy-agent @smithy/types pathe file-entry-cache body-parser ajv-formats eventemitter3 @types/react-dom @typescript-eslint/utils lodash flat-cache is-docker std-env ci-info bytes express setprototypeof range-parser diff @types/json-schema @standard-schema/spec dom-accessibility-api callsites enhanced-resolve pako tough-cookie playwright-core esquery supports-preserve-symlinks-flag require-directory concat-map path-parse tapable levn type-check esrecurse @jest/types parse-json optionator natural-compare toidentifier fast-levenshtein strip-final-newline merge-descriptors jsonfile prelude-ls import-fresh source-map-support vitest prettier is-plain-obj fastq @radix-ui/react-compose-refs es-object-atoms @aws-sdk/types deep-is @eslint-community/regexpp postcss-selector-parser @vitest/mocker acorn-jsx escape-html @vitest/pretty-format @typescript-eslint/parser mdn-data word-wrap tailwindcss tinyrainbow @vitest/utils @eslint/js json-stable-stringify-without-jsonify @opentelemetry/resources reusify @typescript-eslint/tsconfig-utils assertion-error make-dir normalize-path @typescript-eslint/type-utils @humanwhocodes/module-importer @jest/schemas is-unicode-supported is-extglob etag ee-first css-tree restore-cursor parent-module playwright @opentelemetry/api-logs cosmiconfig @typescript-eslint/eslint-plugin @typescript-eslint/project-service unpipe ansi-escapes obug asynckit combined-stream slash cli-cursor ieee754 @nodelib/fs.walk @nodelib/fs.scandir delayed-stream clsx @nodelib/fs.stat @eslint/core run-parallel domutils parseurl is-arrayish kleur vary wrappy @types/unist jest-worker lines-and-columns rolldown dequal queue-microtask domhandler proxy-addr expect-type merge2 sharp retry @types/chai mkdirp tinybench saxes fflate @sinclair/typebox call-bind proxy-from-env dom-serializer get-tsconfig buffer-from define-lazy-prop rollup has-property-descriptors forwarded @humanwhocodes/retry @radix-ui/react-context jsdom loose-envify @eslint/plugin-kit @aws-sdk/token-providers doctrine @aws-sdk/core tsconfig-paths cjs-module-lexer @eslint/config-array gaxios define-data-property tldts-core json-parse-even-better-errors @eslint/config-helpers @opentelemetry/semantic-conventions html-encoding-sniffer jest-util @eslint/object-schema extend ts-api-utils @humanfs/node tar-stream json-buffer data-urls which-typed-array object-keys lodash.merge @eslint/eslintrc @smithy/node-http-handler @radix-ui/primitive log-symbols esprima @vitest/expect use-sync-external-store end-of-stream @opentelemetry/api @rolldown/binding-linux-x64-gnu indent-string tldts d3-array define-properties @smithy/core chownr slice-ansi @noble/hashes domelementtype @humanfs/core @aws-sdk/credential-provider-web-identity set-function-length @swc/helpers core-util-is split2 @aws-sdk/credential-provider-node @radix-ui/react-use-layout-effect anymatch is-regex p-try @img/sharp-libvips-linux-x64 rxjs xmlchars @floating-ui/dom xml-name-validator @opentelemetry/instrumentation for-each schema-utils gcp-metadata w3c-xmlserializer @floating-ui/core @img/sharp-linux-x64 available-typed-arrays @aws-sdk/credential-provider-env is-typed-array resolve-pkg-maps async @radix-ui/react-use-controllable-state htmlparser2 tsx env-paths @img/colour decimal.js why-is-node-running possible-typed-array-names is-callable write-file-atomic mimic-fn axios @aws-sdk/credential-provider-ini @floating-ui/utils @aws-sdk/nested-clients is-promise google-auth-library follow-redirects @smithy/signature-v4 sprintf-js xtend @vitejs/plugin-react merge-stream data-uri-to-buffer @aws-sdk/credential-provider-sso kind-of @emnapi/runtime @smithy/fetch-http-handler lucide-react @smithy/util-utf8 hosted-git-info mute-stream ip-address strip-indent deepmerge jackspeak get-east-asian-width safe-regex-test node-addon-api es-abstract foreground-child @rollup/rollup-linux-x64-gnu object.assign long @aws-sdk/credential-provider-http @playwright/test is-generator-function @aws-sdk/xml-builder ora sax d3-shape @ungap/structured-clone marked google-logging-utils arg path-is-absolute prop-types @csstools/css-tokenizer error-ex is-symbol @types/babel__traverse d3-path @aws-sdk/signature-v4-multi-region protobufjs is-date-object is-potential-custom-element-name fs.realpath process-nextick-args xmlbuilder regexp.prototype.flags internal-slot jws lightningcss-linux-x64-musl cors string.prototype.trimend @csstools/css-parser-algorithms is-number-object is-bigint @isaacs/cliui @vitest/snapshot path-type @radix-ui/react-presence @radix-ui/react-use-callback-ref is-shared-array-buffer is-string internmap is-boolean-object @types/ms which-boxed-primitive string.prototype.trimstart es-to-primitive @tailwindcss/oxide typed-array-buffer string.prototype.trim @types/babel__template set-function-name typed-array-length functions-have-names is-array-buffer get-symbol-description function.prototype.name eventsource-parser typed-array-byte-offset array-buffer-byte-length @radix-ui/react-id pify bl has-proto web-streams-polyfill @opentelemetry/sdk-trace-base @tailwindcss/node @babel/helper-annotate-as-pure unbox-primitive html-escaper @vitest/runner is-weakref @csstools/css-calc @humanfs/types is-weakset pure-rand @testing-library/dom is-weakmap @radix-ui/react-use-effect-event date-fns postgres-array arraybuffer.prototype.slice typed-array-byte-length safe-array-concat package-json-from-dist clone hermes-estree css-select jest-regex-util postcss-value-parser is-map is-set which-collection pg-protocol @csstools/color-helpers @types/yargs is-negative-zero router cli-spinners axe-core sisteransi hermes-parser @floating-ui/react-dom @types/ws ecdsa-sig-formatter data-view-byte-offset tar data-view-byte-length pump is-data-view stop-iteration-iterator @radix-ui/react-portal @bcoe/v8-coverage @babel/plugin-syntax-jsx @aws-sdk/credential-provider-login which-builtin-type figures data-view-buffer eslint-plugin-react-hooks micromark-util-symbol own-keys @csstools/css-color-parser dayjs tmp @types/babel__generator @smithy/credential-provider-imds @radix-ui/react-dismissable-layer @types/babel__core typescript-eslint reflect.getprototypeof is-finalizationregistry is-async-function terser jsonc-parser import-in-the-middle @asamuzakjp/css-color lz-string colorette d3-interpolate events safe-push-apply @smithy/util-buffer-from oxc-parser micromark-util-character confbox wsl-utils binary-extensions async-function postgres-interval @babel/helper-create-class-features-plugin unist-util-visit @tailwindcss/oxide-linux-x64-gnu postgres-date generator-function tiny-invariant @babel/helper-member-expression-to-functions fast-xml-parser @smithy/is-array-buffer @grpc/proto-loader pg-types d3-color hono @radix-ui/react-focus-scope @types/hast pngjs unist-util-visit-parents globby postgres-bytea @babel/helper-replace-supers @babel/helper-skip-transparent-expression-wrappers buffer-crc32 @radix-ui/react-focus-guards istanbul-lib-instrument set-proto cli-width @aws/lambda-invoke-store event-target-shim @inquirer/type @babel/plugin-syntax-typescript d3-format tailwind-merge minizlib unist-util-is cssesc abort-controller css-what eastasianwidth @types/aria-query symbol-tree siginfo node-domexception jest-message-util unist-util-stringify-position react-refresh @types/debug eventsource @protobufjs/utf8 @protobufjs/codegen lilconfig is-binary-path pirates d3-time lodash.isplainobject @radix-ui/react-collection is-interactive nopt set-cookie-parser @babel/helper-optimise-call-expression @sentry/core @ai-sdk/provider micromark-util-types @radix-ui/react-direction d3-timer @pkgjs/parseargs acorn-walk @types/send pg-int8 @types/d3-interpolate dompurify vfile-message d3-time-format @babel/plugin-transform-modules-commonjs istanbul-lib-coverage pg @types/pg nth-check mimic-response d3-scale @types/d3-shape pg-connection-string micromark-util-sanitize-uri micromark-util-encode property-information @hono/node-server @sindresorhus/is strnum micromark-factory-space redent @protobufjs/base64 @aws-sdk/credential-provider-process @protobufjs/pool @inquirer/core @next/env p-map @types/d3-time bowser @protobufjs/eventemitter @testing-library/jest-dom abbrev @types/mdast is-plain-object vfile @protobufjs/fetch default-browser shell-quote istanbul-reports whatwg-encoding unicorn-magic express-rate-limit is-inside-container @emnapi/core @tanstack/query-core jest-diff @radix-ui/react-roving-focus object.values micromark hookified @types/d3-path character-entities @opentelemetry/sdk-metrics d3-ease @alloc/quick-lru @testing-library/react array-includes istanbul-lib-report @jridgewell/source-map mdast-util-from-markdown boolbase aria-hidden es-shim-unscopables @radix-ui/react-dialog array.prototype.flat @rollup/pluginutils destroy react-remove-scroll @radix-ui/react-use-size array.prototype.flatmap pg-pool @octokit/types mdast-util-to-string pg-cloudflare zod-to-json-schema default-browser-id ast-types prompts character-entities-legacy @radix-ui/react-arrow jest-matcher-utils @radix-ui/react-popper run-applescript immer safe-stable-stringify fetch-blob bundle-name pkg-types archiver-utils json-schema-typed decamelize object.fromentries @types/trusted-types bignumber.js @protobufjs/float @octokit/openapi-types devlop @types/deep-eql micromark-core-commonmark dedent micromark-util-chunked core-js zustand zwitch unified micromark-util-subtokenize micromark-factory-whitespace micromark-factory-destination pgpass use-callback-ref use-sidecar formdata-polyfill ccount @types/d3-scale micromark-util-decode-numeric-character-reference micromark-util-html-tag-name @types/d3-color reselect is-decimal lodash.isboolean micromark-factory-title micromark-util-resolve-all @emnapi/wasi-threads @rollup/rollup-linux-x64-musl micromark-util-normalize-identifier @modelcontextprotocol/sdk micromark-util-combine-extensions micromark-factory-label detect-node-es cssstyle pkce-challenge is-alphanumerical react-remove-scroll-bar @colors/colors @radix-ui/react-use-rect next jest-mock utils-merge @xmldom/xmldom leven process-warning is-alphabetical regenerator-runtime mdast-util-to-markdown @testing-library/user-event object.entries @types/express react-style-singleton @types/express-serve-static-core chardet @tanstack/react-query comma-separated-tokens decode-named-character-reference micromark-util-classify-character get-nonce @sinonjs/fake-timers object-hash setimmediate axobject-query @types/connect micromark-util-decode-string @grpc/grpc-js @radix-ui/rect @inquirer/figures jwa string.prototype.matchall pino-abstract-transport es-toolkit @opentelemetry/sdk-logs bail is-obj @oxc-parser/binding-linux-x64-gnu mdast-util-to-hast is-path-inside unplugin json-schema ansi-colors lodash.camelcase unist-util-position @radix-ui/react-visually-hidden web-vitals test-exclude longest-streak real-require proc-log @napi-rs/wasm-runtime @adobe/css-tools methods neo-async class-variance-authority @types/serve-static css.escape space-separated-tokens @cspotcode/source-map-support has-bigints jest-haste-map @types/d3-timer remark-parse magicast jsx-ast-utils @types/yargs-parser unrs-resolver lie is-hexadecimal hast-util-whitespace @opentelemetry/otlp-transformer globalthis json-bigint tar-fs @babel/plugin-transform-typescript bidi-js require-in-the-middle expect styled-jsx mdast-util-phrasing parse-entities @types/istanbul-reports bluebird node-int64 trough babel-plugin-polyfill-corejs3 character-reference-invalid character-entities-html4 socks jest-validate @inquirer/confirm eslint-plugin-react sonic-boom @jest/transform eslint-import-resolver-node eslint-module-utils @types/d3-ease @opentelemetry/otlp-exporter-base webpack-sources micromark-extension-gfm-table immediate type-detect napi-postinstall jsonwebtoken @istanbuljs/schema @next/swc-linux-x64-gnu style-to-object ajv-keywords markdown-table stringify-entities @radix-ui/react-tabs file-type @types/istanbul-lib-coverage micromark-extension-gfm-autolink-literal trim-lines @inquirer/ansi @img/sharp-libvips-linuxmusl-x64 progress @img/sharp-linuxmusl-x64 eslint-plugin-import pkg-dir zod-validation-error lodash.isstring @pnpm/exe.linux-x64 @babel/plugin-syntax-import-attributes pino autoprefixer lodash.once dot-prop @babel/plugin-transform-react-jsx-source @aws-sdk/middleware-sdk-s3 normalize-package-data @opentelemetry/sdk-trace react-router mdast-util-gfm-table inline-style-parser es-iterator-helpers crc-32 extend-shallow mdast-util-find-and-replace @types/body-parser mdast-util-gfm-task-list-item node-gyp-build @babel/plugin-transform-react-jsx-self regjsparser color-string @jest/fake-timers mdast-util-gfm-strikethrough @types/d3-array @babel/preset-typescript bn.js istanbul-lib-source-maps @jest/environment watchpack babel-plugin-istanbul @tybys/wasm-util micromark-extension-gfm-strikethrough micromark-extension-gfm-footnote p-retry mdast-util-gfm-autolink-literal lodash.isnumber path-expression-matcher @exodus/bytes @radix-ui/react-popover mdast-util-gfm micromark-extension-gfm-task-list-item module-details-from-path fs-constants any-promise @aws-sdk/client-s3 deep-eql micromark-extension-gfm @babel/plugin-transform-destructuring array.prototype.tosorted micromark-extension-gfm-tagfilter rfdc @csstools/css-syntax-patches-for-csstree loupe @rolldown/binding-linux-x64-musl check-error pathval remark-gfm b4a @types/http-errors lodash.isinteger array.prototype.findlast defaults @radix-ui/react-dropdown-menu fast-xml-builder object.groupby @radix-ui/number stylis smart-buffer bare-events @radix-ui/react-menu fast-check exsolve lodash.includes mimic-function lodash.debounce @types/range-parser decompress-response array-union core-js-compat graphql mdast-util-gfm-footnote @types/istanbul-lib-report jszip string.prototype.repeat array.prototype.findlastindex array-flatten remark-rehype @jest/expect-utils yoctocolors compress-commons @unrs/resolver-binding-linux-x64-gnu zip-stream webpack @radix-ui/react-use-previous validate-npm-package-name set-blocking babel-plugin-jest-hoist babel-preset-jest framer-motion @asamuzakjp/dom-selector streamx stack-utils char-regex @radix-ui/react-use-is-hydrated archiver @sinonjs/commons tinyspy @ai-sdk/provider-utils fraction.js @types/estree-jsx @radix-ui/react-tooltip @types/retry fast-safe-stringify mz wcwidth spdx-expression-parse crc32-stream p-timeout babel-jest @radix-ui/react-select @jest/console @rtsao/scc @tailwindcss/oxide-linux-x64-musl @babel/plugin-transform-classes tree-kill pino-std-serializers yauzl path-browserify package-manager-detector fast-fifo lodash-es @protobufjs/aspromise fast-wrap-ansi @supabase/postgrest-js thenify-all cli-truncate smol-toml jest-environment-node @nodable/entities color string-length defu @types/lodash get-package-type cac estree-util-is-identifier-name @sindresorhus/merge-streams @inquirer/external-editor http-cache-semantics @babel/helper-create-regexp-features-plugin @radix-ui/react-label thenify webpack-virtual-modules @supabase/auth-js is-buffer @opentelemetry/context-async-hooks mdast-util-mdx-jsx nwsapi @anthropic-ai/sdk rrweb-cssom fast-string-truncated-width @jest/test-result @tailwindcss/vite jest-get-type @babel/plugin-syntax-nullish-coalescing-operator bser @radix-ui/react-use-escape-keydown remark-stringify ufo @babel/plugin-transform-block-scoping text-decoder @types/use-sync-external-store pretty-ms on-headers @babel/plugin-transform-for-of @types/geojson @supabase/realtime-js require-main-filename mrmime xml-naming jest-snapshot @babel/plugin-transform-arrow-functions @babel/plugin-transform-parameters redux @supabase/functions-js tinypool @supabase/supabase-js @types/qs @babel/helper-define-polyfill-provider @vercel/oidc isobject regexpu-core which-module mdast-util-mdxjs-esm @babel/plugin-transform-async-to-generator tagged-tag fast-string-width jest-watcher @types/json5 @js-sdsl/ordered-map json-schema-to-ts jest-resolve is-extendable eslint-config-prettier @smithy/protocol-http reflect-metadata wordwrap @supabase/storage-js dir-glob @standard-schema/utils mdast-util-mdx-expression fast-equals @radix-ui/react-toggle @babel/plugin-syntax-optional-chaining regenerate-unicode-properties socks-proxy-agent @radix-ui/react-separator effect @radix-ui/react-collapsible arrify @babel/plugin-transform-class-properties @babel/plugin-transform-optional-chaining escodegen @babel/plugin-transform-shorthand-properties victory-vendor @babel/plugin-transform-unicode-regex parse-ms @babel/helper-wrap-function jest-config language-subtag-registry @webassemblyjs/wast-printer @webassemblyjs/wasm-parser @vitest/coverage-v8 @webassemblyjs/wasm-gen @webassemblyjs/wasm-edit @webassemblyjs/utf8 @types/stack-utils motion-dom loader-utils postcss-load-config recharts @inquirer/prompts @babel/helper-remap-async-to-generator cookie-es decimal.js-light ast-types-flow react-hook-form @aws-crypto/util eslint-plugin-jsx-a11y damerau-levenshtein make-error @radix-ui/react-checkbox hast-util-to-jsx-runtime consola babel-plugin-polyfill-regenerator language-tags requires-port oxc-resolver motion-utils @webassemblyjs/ast @webassemblyjs/helper-wasm-bytecode node-exports-info spdx-license-ids eslint-import-resolver-typescript @aws-sdk/util-endpoints regenerate @protobufjs/path @jest/source-map @babel/plugin-transform-nullish-coalescing-operator unicode-match-property-value-ecmascript jest-leak-detector @babel/plugin-transform-template-literals process @webassemblyjs/leb128 @webassemblyjs/wasm-opt @webassemblyjs/helper-buffer @babel/plugin-transform-regenerator xml2js @babel/plugin-transform-named-capturing-groups-regex @radix-ui/react-switch atomic-sleep minimalistic-assert @webassemblyjs/helper-api-error @babel/plugin-syntax-object-rest-spread @babel/plugin-transform-private-methods @jest/reporters asap resolve-cwd @webassemblyjs/helper-wasm-section @aws-crypto/sha256-js readdir-glob jest-each @webassemblyjs/floating-point-hex-parser compression chrome-trace-event jest-runner import-local html-entities min-indent @jest/test-sequencer unicode-property-aliases-ecmascript ansis es-abstract-get @babel/plugin-syntax-class-properties recast @istanbuljs/load-nyc-config @xtuc/ieee754 normalize-url is-document.all dotenv-expand empathic detect-newline standardwebhooks @radix-ui/react-avatar @babel/plugin-transform-async-generator-functions ret babel-plugin-polyfill-corejs2 @babel/plugin-transform-private-property-in-object powershell-utils jest-changed-files @webassemblyjs/ieee754 @babel/plugin-transform-object-rest-spread jest-resolve-dependencies pend lazystream @jest/globals unicode-match-property-ecmascript jest-docblock secure-json-parse string.prototype.includes react-redux deep-extend emittery jest-runtime compressible @babel/plugin-syntax-optional-catch-binding @babel/plugin-syntax-async-generators @babel/plugin-syntax-numeric-separator @noble/ciphers @babel/plugin-syntax-json-strings events-universal v8-to-istanbul unicode-canonical-property-names-ecmascript client-only sucrase @typescript/typescript-linux-x64 ejs big-integer @babel/plugin-transform-class-static-block @parcel/watcher pdfjs-dist synckit @babel/plugin-syntax-logical-assignment-operators @swc/core @babel/plugin-transform-optional-catch-binding @webassemblyjs/helper-numbers uglify-js @inquirer/select @xtuc/long environment @babel/plugin-transform-export-namespace-from style-to-js jest-circus jest-cli @radix-ui/react-accordion iceberg-js node-gyp-build-optional-packages regjsgen retry-request react-markdown @jest/expect fast-sha256 preact @jest/core @stablelib/base64 @tailwindcss/postcss @aws-sdk/util-user-agent-node d3-dispatch @babel/plugin-syntax-top-level-await read-pkg quick-lru @radix-ui/react-radio-group @types/prop-types @babel/plugin-transform-logical-assignment-operators sirv ast-v8-to-istanbul @radix-ui/react-scroll-area is-bun-module @types/tough-cookie @sentry/node @inquirer/input jest @aws-sdk/middleware-user-agent @keyv/serialize ts-node through2 immutable luxon ts-algebra co @tootallnate/once exponential-backoff @babel/plugin-syntax-import-meta @inquirer/checkbox clean-stack import-meta-resolve @radix-ui/react-progress @smithy/util-middleware pluralize duplexify babel-preset-current-node-syntax log-update tmpl @babel/plugin-transform-spread @babel/plugin-transform-literals react-router-dom walker handlebars @types/jest inquirer bare-path @graphql-tools/utils glob-to-regexp @jest/pattern openai rc msgpackr d3-selection @pkgr/core @napi-rs/canvas supports-hyperlinks d3-geo serialize-javascript @babel/plugin-syntax-private-property-in-object @bramus/specificity @radix-ui/react-alert-dialog @babel/plugin-transform-computed-properties yn sonner serialize-error he through p-queue @inquirer/rawlist @inquirer/password @oxc-resolver/binding-linux-x64-gnu bare-fs highlight.js msgpackr-extract listr2 @babel/plugin-syntax-bigint ts-interface-checker commondir @babel/plugin-syntax-class-static-block makeerror @babel/plugin-transform-function-name @babel/preset-env @inquirer/search html-url-attributes collect-v8-coverage miniflare memoize-one @radix-ui/react-toggle-group dom-helpers bare-stream @radix-ui/react-slider @inquirer/expand @octokit/request-error @aws-sdk/middleware-host-header @pinojs/redact @babel/plugin-transform-sticky-regex diff-sequences d3-drag ts-dedent d3-zoom @aws-sdk/region-config-resolver terser-webpack-plugin @inquirer/number @inquirer/editor workerd node-forge @supabase/phoenix @babel/plugin-transform-property-literals @babel/plugin-transform-member-expression-literals @smithy/node-config-provider @tsconfig/node14 @swc/types is-arguments find-cache-dir @polka/url hoist-non-react-statics d3-transition @sec-ant/readable-stream @aws-sdk/middleware-logger ohash @babel/plugin-transform-react-jsx is-generator-fn widest-line html-void-elements w3c-keyname @next/eslint-plugin-next util stream-shift @babel/plugin-transform-modules-systemjs @smithy/smithy-client @tsconfig/node10 @opentelemetry/exporter-trace-otlp-http totalist @aws-sdk/middleware-recursion-detection node-gyp @babel/plugin-transform-modules-umd @babel/plugin-transform-exponentiation-operator @fastify/busboy @aws-sdk/util-user-agent-browser cssom string-argv vue moment jquery discord.js mongoose cross-env nodemon electron puppeteer ethers web3 @solana/web3.js angular svelte bcrypt socket.io sequelize prisma pm2 langchain".split(" ");

// src/engine/analyze.ts
var DAY = 864e5;
var CODE_FILE = /\.(?:[cm]?jsx?|[cm]?tsx?|sh|ps1|bat|cmd|py)$/i;
var BINARY_FILE = /\.(?:node|exe|dll|so|dylib|scr|msi)$/i;
var SIDE_PATH = /(^|\/)(?:\.github|\.circleci|tests?|__tests__|spec|examples?|docs?|benchmarks?|fixtures?|demos?)\//i;
var MAX_CODE_FILE = 6 * 1024 * 1024;
var MAX_HITS_PER_FILE = 2;
var MAX_FOLLOWED = 25;
var POPULAR_DOWNLOADS = 5e4;
var AUTO_SCRIPTS = ["preinstall", "install", "postinstall"];
var decoder = new TextDecoder();
function stripComments(src) {
  const blank = (m) => m.replace(/[^\n]/g, " ");
  return src.replace(/\/\*[\s\S]*?\*\//g, blank).replace(/(^|[\s;{}(),])\/\/[^\n]*/g, (m, pre) => pre + " ".repeat(m.length - pre.length));
}
function snippetAt(src, index) {
  let line = 1;
  for (let i = src.indexOf("\n"); i >= 0 && i < index; i = src.indexOf("\n", i + 1)) line++;
  const start = Math.max(0, index - 40);
  const text = src.slice(start, start + 160).replace(/\s+/g, " ").trim();
  return { line, snippet: `${start > 0 ? "\u2026" : ""}${text}\u2026` };
}
function obfuscationReason(src) {
  const hexVars = (src.match(/\b_0x[0-9a-f]{4,6}\b/g) ?? []).length;
  if (hexVars > 30) return `${hexVars} scrambled _0x\u2026 names`;
  const escapes = (src.match(/\\x[2-7][0-9a-f]/gi) ?? []).length;
  const plain = (src.match(/\\u00[2-7][0-9a-f]/gi) ?? []).length;
  if (plain > 200 && plain * 6 / src.length > 0.03) return "ordinary letters written as \\u codes";
  if (escapes > 300 && escapes * 4 / src.length > 0.3) return "text written almost entirely as \\x codes";
  return null;
}
var HOST_RE = /\b(?:https?|wss?):\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?=[:/"'`\s)?#\\]|$)/gi;
var DOC_HOST = /(^|\.)(?:github\.com|githubusercontent\.com|npmjs\.(?:com|org)|w3\.org|mozilla\.org|nodejs\.org|example\.(?:com|org|net)|ecma-international\.org|tc39\.es|wikipedia\.org|stackoverflow\.com|opensource\.org|apache\.org|json-schema\.org|schema\.org|ietf\.org|unicode\.org|whatwg\.org|typescriptlang\.org|reactjs\.org|react\.dev|feross\.org|microsoft\.com|chromium\.org|google\.com|localhost)$/i;
function readCode(files, pattern) {
  const code = /* @__PURE__ */ new Map();
  const skipped = [];
  for (const f of files) {
    if (!pattern.test(f.name) || /\.d\.[cm]?ts$/i.test(f.name)) continue;
    if (f.size > MAX_CODE_FILE) skipped.push(f.name);
    else code.set(f.name, decoder.decode(f.data));
  }
  return { code, skipped };
}
function scanCode(code, rules, installFiles, strip) {
  const hits = [];
  const hosts = /* @__PURE__ */ new Map();
  const obfuscated = [];
  for (const [file, text] of code) {
    const atInstall = installFiles.has(file);
    if (!atInstall && SIDE_PATH.test(file)) continue;
    const src = strip(text);
    for (const rule of rules) {
      const re = new RegExp(rule.re.source, rule.re.flags + "g");
      const subject = rule.id === "invisible" || rule.id === "offscreen" ? text : src;
      for (let m = re.exec(subject), n = 0; m && n < MAX_HITS_PER_FILE; m = re.exec(subject), n++) hits.push({ rule, file, atInstall, ...snippetAt(text, m.index) });
    }
    for (const m of src.matchAll(HOST_RE)) {
      const host = m[1].toLowerCase();
      if (DOC_HOST.test(host)) continue;
      hosts.set(host, (hosts.get(host) ?? /* @__PURE__ */ new Set()).add(file));
    }
    const reason = obfuscationReason(src);
    if (reason) obfuscated.push({ file, reason, atInstall });
  }
  return { hits, obfuscated, hosts: [...hosts].map(([host, f]) => ({ host, files: [...f] })).sort((a, b) => a.host.localeCompare(b.host)) };
}
function conclude(total, reasons) {
  const score = Math.min(100, total);
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  return {
    score,
    reasons: [...reasons].sort((a, b) => order[a.risk] - order[b.risk]),
    verdict: score >= 70 ? "Dangerous" : score >= 35 ? "Be careful" : score >= 15 ? "Low risk" : "Looks fine"
  };
}
function resolveFile(byName, from, target) {
  const stack = from.includes("/") ? from.split("/").slice(0, -1) : [];
  for (const part of target.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") stack.pop();
    else stack.push(part);
  }
  const base = stack.join("/");
  return [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}.ts`, base ? `${base}/index.js` : "index.js"].find((n) => byName.has(n)) ?? null;
}
function filesRunBy(command2, code, names, programs) {
  const seen = /* @__PURE__ */ new Set();
  const queue = [];
  const add = (f) => {
    if (f && !seen.has(f)) {
      seen.add(f);
      queue.push(f);
    }
  };
  for (const m of command2.matchAll(/(?:\b(?:node|bun|deno|tsx|ts-node|sh|bash|python3?)\s+(?:-{1,2}[\w-]+(?:=\S+)?\s+)*|^|&&\s*|;\s*|\|\|\s*)["']?(\.{0,2}[\w@./-]+)["']?/g)) add(resolveFile(names, "", m[1]));
  while (queue.length && seen.size < MAX_FOLLOWED) {
    const file = queue.shift();
    const text = stripComments(code.get(file) ?? "");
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
function distance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
    const cost = a[i - 1] === b[j - 1] ? 0 : 1;
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[a.length][b.length];
}
var squash = (n) => n.toLowerCase().replace(/^@/, "").replace(/[-_./]/g, "");
function lookalikeOf(name, popular) {
  const s = squash(name);
  if (s.length < 5) return null;
  for (const p of popular) {
    if (p.startsWith("@") && name.startsWith("@") && p.split("/")[0] === name.split("/")[0]) continue;
    const t = squash(p);
    if (t.length < 5) continue;
    if (s === t || distance(s, t) === 1) return p;
  }
  return null;
}
function imitatedPackage(name, downloads) {
  if (downloads == null || downloads >= POPULAR_DOWNLOADS || POPULAR.includes(name)) return null;
  return lookalikeOf(name, POPULAR);
}
var list = (items, max = 3) => items.slice(0, max).join(", ") + (items.length > max ? ` and ${items.length - max} more` : "");
var days = (iso, now) => iso ? Math.floor((now - Date.parse(iso)) / DAY) : null;
var age = (n) => n <= 0 ? "today" : n === 1 ? "yesterday" : `${n} days ago`;
function analyzePackage(input2) {
  const { manifest, files, previous = null, downloads = null, advisories = null } = input2;
  const now = input2.now ?? Date.now();
  const { code, skipped } = readCode(files, CODE_FILE);
  let inner = {};
  const pj = files.find((f) => f.name === "package.json");
  if (pj) {
    try {
      inner = JSON.parse(decoder.decode(pj.data));
    } catch {
    }
  }
  const scripts = inner.scripts ?? manifest.scripts ?? {};
  const names = new Map(files.filter((f) => CODE_FILE.test(f.name)).map((f) => [f.name, f]));
  const programs = new Set(Object.values(typeof inner.bin === "string" ? { bin: inner.bin } : inner.bin ?? {}).map((b) => resolveFile(names, "", String(b))).filter((b) => !!b));
  const installScripts = AUTO_SCRIPTS.filter((s) => scripts[s]).map((s) => ({ name: s, command: scripts[s], files: filesRunBy(scripts[s], code, names, programs) }));
  if (!scripts.install && !scripts.preinstall && files.some((f) => f.name === "binding.gyp")) installScripts.push({ name: "install", command: "node-gyp rebuild", files: [] });
  const installFiles = new Set(installScripts.flatMap((s) => s.files));
  const { hits, hosts, obfuscated } = scanCode(code, CODE_RULES, installFiles, stripComments);
  const reasons = [];
  let score = 0;
  const add = (points, risk, text) => {
    score += points;
    reasons.push({ risk, text });
  };
  const install = (id) => hits.some((h) => h.atInstall && h.rule.id === id);
  const anywhere = (id) => hits.find((h) => h.rule.id === id);
  const known = (advisories ?? []).filter((a) => a.malicious);
  if (known.length) add(100, "critical", `Listed as malicious in the OSV database (${list(known.map((k) => k.id))})`);
  const securityHold = /-security(?:\.\d+)?$/.test(manifest.version) || /security holding package/i.test(manifest.description ?? "");
  if (securityHold) add(100, "critical", "npm replaced this package with an empty one after removing it for security reasons");
  const scriptText = installScripts.map((s) => s.command).join("\n");
  const inScript = (id) => CODE_RULES.some((r) => r.id === id && r.re.test(scriptText));
  if (inScript("exfil") || inScript("catcher")) add(75, "critical", "The install command itself contacts a data drop-off point");
  const codeSize = [...code.values()].reduce((n, t) => n + t.length, 0);
  const tiny = code.size <= 6 && codeSize < 4e4;
  for (const s of installScripts) {
    const bad = SCRIPT_RULES.find((r) => r.re.test(s.command));
    if (bad) add(bad.risk === "critical" ? 80 : 45, bad.risk, `The ${s.name} script ${bad.text}`);
  }
  const online = install("network") || install("exfil") || install("catcher") || install("ip-url");
  if (install("decode-run")) add(80, "critical", "Decodes hidden code and runs it during install");
  if (obfuscated.some((o) => o.atInstall)) add(75, "critical", "Runs scrambled, unreadable code during install");
  if (install("exfil") || install("catcher")) add(75, "critical", "Contacts a data drop-off point (webhook, bot or request catcher) during install");
  const secretHits = hits.filter((h) => h.atInstall && h.rule.id === "secrets");
  const onlyRegistry = secretHits.every((h) => /\.npmrc/.test(h.snippet) && !/\.ssh|\.aws|git-credentials/.test(h.snippet) && /npm_config_registry|registry\.npmjs\.org/.test(code.get(h.file) ?? ""));
  if (secretHits.length && online) {
    if (onlyRegistry) add(20, "medium", "Reads your npm settings file and goes online during install \u2014 normal for tools that download a program");
    else add(75, "critical", "Looks for saved credentials and goes online during install");
  }
  if (install("env-dump") && online) add(60, "critical", "Collects all environment variables and goes online during install");
  if (install("recon") && online) add(40, "high", "Identifies your computer and goes online during install");
  if (install("spread")) add(60, "critical", "Can publish packages or edit repositories during install");
  if (install("persist")) add(50, "high", "Sets something to start again later during install");
  if (install("reverse-shell")) add(80, "critical", "Opens a remote shell to somebody else during install");
  else if (anywhere("reverse-shell")) add(70, "critical", `Can open a remote shell to somebody else (${anywhere("reverse-shell").file})`);
  if (install("system-files")) add(60, "critical", "Reads the list of accounts on your computer during install");
  if (install("hidden-names") || install("xor-text")) add(65, "critical", "Hides the names of the modules and commands it uses during install");
  if (install("runtime")) add(55, "high", "Downloads a second JavaScript runtime and hands over to it during install");
  if (install("eval") && install("network")) add(45, "high", "Goes online and runs code built from text during install");
  if (install("pipe-shell")) add(75, "critical", "Downloads a script and runs it during install");
  if (install("detached")) add(tiny ? 40 : 25, tiny ? "high" : "medium", "Leaves a hidden program running after the install");
  const unread = skipped.filter((f) => installFiles.has(f));
  if (unread.length) add(45, "high", `Runs a file too large to be ordinary code during install (${unread[0]})`);
  if (install("ip-url")) add(40, "high", "Contacts a bare IP address during install");
  if (!install("decode-run") && anywhere("decode-run")) add(45, "high", `Runs code it has just decoded (${anywhere("decode-run").file})`);
  if (anywhere("invisible")) add(75, "critical", `Hides data in invisible characters (${anywhere("invisible").file})`);
  if (anywhere("offscreen")) add(45, "high", `Pushes code off the screen with hundreds of spaces (${anywhere("offscreen").file})`);
  if (anywhere("wipe")) add(60, "critical", `Contains a command that deletes your home folder (${anywhere("wipe").file})`);
  if (obfuscated.length && !obfuscated.some((o) => o.atInstall)) add(50, "high", `Contains scrambled, unreadable code (${list(obfuscated.map((o) => o.file), 2)})`);
  if (!install("hidden-names") && !install("xor-text") && anywhere("hidden-names")) add(40, "high", `Hides the names of what it uses (${anywhere("hidden-names").file})`);
  if (!install("system-files") && anywhere("system-files")) add(15, "medium", `Mentions the system's account file (${anywhere("system-files").file})`);
  const publisher = hits.find((h) => h.rule.id === "spread" && /npm\s+publish/.test(h.snippet));
  const loops = publisher && /Math\.random|setInterval|setTimeout|while\s*[([]|uniqueNames/.test(code.get(publisher.file) ?? "");
  if (!install("spread") && publisher && loops && code.size <= 12) add(40, "high", `Publishes packages to npm over and over (${publisher.file})`);
  if (!install("catcher") && anywhere("catcher")) add(45, "high", `Reports to a request-catcher site (${anywhere("catcher").file})`);
  if (!install("pipe-shell") && anywhere("pipe-shell")) add(35, "high", `Downloads a script and runs it (${anywhere("pipe-shell").file})`);
  const together = (...ids) => {
    const at = ids.map((id) => new Set(hits.filter((h) => h.rule.id === id).map((h) => h.file)));
    return [...at[0]].find((f) => at.every((s) => s.has(f)));
  };
  if (tiny && !online) {
    const steals = together("env-dump", "network");
    const spies = hits.some((h) => h.rule.id === "recon" && /hostname\(\)|userInfo\(\)|whoami/.test(h.snippet)) ? together("recon", "network") : void 0;
    if (steals) add(45, "high", `A very small package that collects all environment variables and goes online (${steals})`);
    else if (spies) add(35, "high", `A very small package that identifies your computer and goes online (${spies})`);
  }
  const fromUrl = Object.entries({ ...manifest.dependencies, ...inner.dependencies, ...inner.optionalDependencies }).filter(([, v]) => /^https?:\/\//.test(v) && !/^https?:\/\/(?:[\w-]+\.)*(?:github|githubusercontent|gitlab|npmjs|sheetjs)\.(?:com|org)\//.test(v));
  if (fromUrl.length) add(45, "high", `Pulls a dependency from outside npm, where it can change at any time (${list(fromUrl.map(([n, v]) => `${n} from ${v.split("/")[2]}`), 2)})`);
  if (!install("exfil") && anywhere("exfil")) add(25, "medium", `Mentions a webhook, bot or request-catcher address (${anywhere("exfil").file})`);
  const imitates = imitatedPackage(manifest.name, downloads);
  if (imitates) add(35, "high", `The name is almost identical to the popular package "${imitates}"`);
  if (previous) {
    const before = previous.scripts ?? {};
    const added = installScripts.filter((s) => !before[s.name] && s.command !== "node-gyp rebuild");
    if (added.length) add(25, "medium", `This version added a script that runs at install (${added.map((s) => s.name).join(", ")}) \u2014 ${previous.version} had none`);
    const publishedSafely = !!previous.dist.attestations && !manifest.dist.attestations;
    if (publishedSafely) add(20, "medium", `${previous.version} was published from a verified build; this version wasn't`);
    const fresh = (input2.newDependencies ?? []).filter((d) => {
      const n = days(d.created, now);
      return n != null && n < 30;
    });
    if (fresh.length) add(45, "high", `This version added a dependency that is itself brand new (${list(fresh.map((d) => d.name))})`);
  }
  const packageAge = days(input2.created, now);
  const versionAge = days(input2.published, now);
  if (packageAge != null && packageAge < 30) add(15, "medium", `The package first appeared on npm ${age(packageAge)}`);
  else if (versionAge != null && versionAge < 3) add(5, "low", `This version was published ${age(versionAge)} \u2014 bad releases are usually caught within a few days`);
  if (downloads != null && downloads < 100) add(5, "low", `Only ${downloads} downloads last week`);
  const vulns = (advisories ?? []).filter((a) => !a.malicious);
  if (vulns.length) add(15, "medium", `${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"} in this version \u2014 a newer one may fix ${vulns.length === 1 ? "it" : "them"}`);
  if (manifest.deprecated) add(5, "low", "The author marked this version as deprecated");
  if (installScripts.length && !reasons.some((r) => r.text.includes("install"))) {
    add(install("network") || install("exec") ? 10 : 5, "low", install("network") ? "Downloads something when you install it \u2014 normal for tools that ship a program" : "Runs a script when you install it");
  }
  return {
    name: manifest.name,
    version: manifest.version,
    description: manifest.description ?? "",
    ecosystem: "npm",
    ...conclude(score, reasons),
    installScripts,
    hits,
    hosts,
    obfuscated,
    imitates,
    advisories,
    skipped,
    binaries: files.filter((f) => BINARY_FILE.test(f.name)).map((f) => f.name),
    dependencies: Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies }),
    files: files.map((f) => ({ name: f.name, size: f.size })),
    publisher: manifest._npmUser?.name ?? null,
    provenance: !!manifest.dist.attestations,
    published: input2.published ?? null,
    created: input2.created ?? null,
    downloads,
    previousVersion: previous?.version ?? null,
    sources: code
  };
}
function addedDependencies(manifest, previous) {
  if (!previous) return [];
  const before = { ...previous.dependencies, ...previous.optionalDependencies };
  return Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies }).filter((d) => !before[d]);
}

// src/engine/lockfile.ts
var REGISTRY_HOST = /^https?:\/\/(?:registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmmirror\.com)\//;
var outsideOf = (resolved) => typeof resolved === "string" && /^(?:https?|git|ssh|github)/.test(resolved) && !REGISTRY_HOST.test(resolved) ? resolved.replace(/#.*$/, "").slice(0, 160) : null;
function parseNpm(text) {
  const lock = JSON.parse(text);
  const out = [];
  if (lock.packages) {
    const root = lock.packages[""] ?? {};
    const direct = new Set(Object.keys({ ...root.dependencies, ...root.devDependencies, ...root.optionalDependencies }));
    for (const [path2, e] of Object.entries(lock.packages)) {
      const at = path2.lastIndexOf("node_modules/");
      if (at < 0 || e.link || !e.version) continue;
      const folder = path2.slice(at + "node_modules/".length);
      out.push({ name: e.name ?? folder, version: e.version, installScript: !!e.hasInstallScript, outside: outsideOf(e.resolved), direct: at === 0 && direct.has(folder), dev: !!e.dev });
    }
    return out;
  }
  const walk = (deps, top) => {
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
function parseYarn(text) {
  const out = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const head = block.match(/^"?((?:@[^/@\s"]+\/)?[^@\s",]+)@([^\n]*):\s*$/m);
    const version = block.match(/^\s+version:?\s+"?([^"\s]+)"?/m);
    if (!head || !version || /@workspace:/.test(block.split("\n")[0])) continue;
    const alias = head[2].match(/^npm:((?:@[^/@\s"]+\/)?[^@\s",]+)@/);
    const resolved = block.match(/^\s+(?:resolved|resolution):?\s+"?([^"\s]+)"?/m)?.[1];
    out.push({ name: alias ? alias[1] : head[1], version: version[1], installScript: null, outside: outsideOf(resolved), direct: false, dev: false });
  }
  return out;
}
function parsePnpm(text) {
  const from = text.search(/^packages:/m);
  if (from < 0) return [];
  const rest = text.slice(from + "packages:".length);
  const end = rest.search(/^\S/m);
  const section = end < 0 ? rest : rest.slice(0, end);
  const out = [];
  for (const block of section.split(/\n(?= {2}\S)/)) {
    const m = block.match(/^\s*'?\/?((?:@[^/@\s']+\/)?[^/@\s']+)[@/]([0-9][^:('\s]*)/);
    if (!m) continue;
    const tarball = block.match(/tarball:\s*([^,}\s]+)/)?.[1];
    out.push({ name: m[1], version: m[2], installScript: /^\s+requiresBuild:\s*true/m.test(block), outside: outsideOf(tarball), direct: false, dev: /^\s+dev:\s*true/m.test(block) });
  }
  if (!out.some((p) => p.installScript)) return out.map((p) => ({ ...p, installScript: null }));
  return out;
}
function parseLockfile(text) {
  const t = text.trimStart();
  let kind, packages;
  if (t.startsWith("{")) {
    let json;
    try {
      json = JSON.parse(t);
    } catch {
      throw new Error("This JSON file is damaged and can't be read");
    }
    if (!json.lockfileVersion && !json.packages) throw new Error("This looks like package.json. Use package-lock.json instead \u2014 it lists the exact versions that get installed");
    kind = "npm";
    packages = parseNpm(t);
  } else if (/^lockfileVersion:/m.test(t)) {
    kind = "pnpm";
    packages = parsePnpm(t);
  } else if (/yarn lockfile|^__metadata:/m.test(t)) {
    kind = "yarn";
    packages = parseYarn(t);
  } else throw new Error("Not a lockfile. Use package-lock.json, yarn.lock or pnpm-lock.yaml");
  const seen = /* @__PURE__ */ new Map();
  for (const p of packages) {
    const key = `${p.name}@${p.version}@${p.outside ?? ""}`;
    const same = seen.get(key);
    seen.set(key, same ? { ...same, direct: same.direct || p.direct, dev: same.dev && p.dev, installScript: same.installScript || p.installScript } : p);
  }
  if (!seen.size) throw new Error("This lockfile doesn't list any packages");
  return { kind, packages: [...seen.values()] };
}
var BATCH = 500;
var DETAIL_WORKERS = 8;
var MAX_DETAILS = 400;
async function pool(items, workers, work) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(workers, queue.length) }, async () => {
    while (queue.length) await work(queue.shift());
  }));
}
function fixFor(v, name, version) {
  const fixes = [];
  for (const a of v.affected ?? []) {
    if (a.package?.name !== name) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed && compareVersions(e.fixed, version) > 0) fixes.push(e.fixed);
  }
  return fixes.sort(compareVersions)[0] ?? null;
}
async function auditProject(lock, onProgress) {
  const issues = [];
  const checkable = lock.packages.filter((p) => p.version && !p.outside);
  for (const p of lock.packages) if (p.outside) issues.push({ pkg: p, kind: "outside", ids: [], text: `Downloaded from ${p.outside}, not from npm` });
  onProgress(`Checking ${checkable.length} packages for known problems\u2026`);
  let osvFailed = false;
  const found = /* @__PURE__ */ new Map();
  const batches = Array.from({ length: Math.ceil(checkable.length / BATCH) }, (_, i) => checkable.slice(i * BATCH, (i + 1) * BATCH));
  await pool(batches, 3, async (batch) => {
    try {
      const res = await fetch("https://api.osv.dev/v1/querybatch", { method: "POST", body: JSON.stringify({ queries: batch.map((p) => ({ package: { name: p.name, ecosystem: "npm" }, version: p.version })) }) });
      if (!res.ok) throw new Error(String(res.status));
      const { results } = await res.json();
      results.forEach((r, i) => {
        if (r.vulns?.length) found.set(batch[i], r.vulns.map((v) => v.id));
      });
    } catch {
      osvFailed = true;
    }
  });
  const details = /* @__PURE__ */ new Map();
  const ids = [...new Set([...found.values()].flat())].slice(0, MAX_DETAILS);
  if (ids.length) onProgress(`Reading ${ids.length} advisories\u2026`);
  await pool(ids, DETAIL_WORKERS, async (id) => {
    try {
      const res = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
      if (res.ok) details.set(id, await res.json());
    } catch {
    }
  });
  for (const [pkg, list2] of found) {
    const bad = list2.filter((id) => id.startsWith("MAL-") || details.has(id) && isMalwareAdvisory(details.get(id)));
    if (bad.length) {
      issues.push({ pkg, kind: "malware", ids: bad, text: "Listed as malware \u2014 remove it and change the passwords and tokens on every computer that installed it" });
      continue;
    }
    const fixes = list2.map((id) => details.has(id) ? fixFor(details.get(id), pkg.name, pkg.version) : null);
    const fixedIn = fixes.every(Boolean) ? fixes.sort(compareVersions)[fixes.length - 1] : null;
    issues.push({ pkg, kind: "vulnerable", ids: list2, fixedIn, text: `${list2.length} known vulnerabilit${list2.length === 1 ? "y" : "ies"}${fixedIn ? ` \u2014 fixed in ${fixedIn}` : ""}` });
  }
  const names = new Map(checkable.map((p) => [p.name, p]));
  const close = [...names.keys()].filter((n) => imitatedPackage(n, 0));
  if (close.length) onProgress("Checking names that resemble popular packages\u2026");
  await pool(close, DETAIL_WORKERS, async (name) => {
    const original = imitatedPackage(name, await fetchDownloads(name));
    if (original) issues.push({ pkg: names.get(name), kind: "lookalike", ids: [], text: `Name is almost identical to the popular package "${original}"` });
  });
  const order = { malware: 0, lookalike: 1, outside: 2, vulnerable: 3 };
  issues.sort((a, b) => order[a.kind] - order[b.kind] || Number(b.pkg.direct) - Number(a.pkg.direct) || b.ids.length - a.ids.length || a.pkg.name.localeCompare(b.pkg.name));
  return {
    kind: lock.kind,
    total: lock.packages.length,
    issues,
    osvFailed,
    withScripts: lock.packages.filter((p) => p.installScript).sort((a, b) => a.name.localeCompare(b.name)),
    scriptsUnknown: lock.packages.every((p) => p.installScript == null)
  };
}

// src/engine/zip.ts
var SIG_EOCD = 101010256;
var SIG_CENTRAL = 33639248;
var SIG_LOCAL = 67324752;
async function inflateRaw(data) {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
function readZip(zip) {
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 65535); i--) {
    if (dv.getUint32(i, true) === SIG_EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("Not a ZIP or CRX file");
  const count2 = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  const decoder4 = new TextDecoder();
  const entries = [];
  for (let n = 0; n < count2; n++) {
    if (dv.getUint32(p, true) !== SIG_CENTRAL) throw new Error("Corrupt ZIP directory");
    const method = dv.getUint16(p + 10, true);
    const compressedSize = dv.getUint32(p + 20, true);
    const size = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLen = dv.getUint16(p + 32, true);
    const localOffset = dv.getUint32(p + 42, true);
    const name = decoder4.decode(zip.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith("/")) continue;
    entries.push({
      name,
      size,
      compressedSize,
      read: async () => {
        if (dv.getUint32(localOffset, true) !== SIG_LOCAL) throw new Error(`Corrupt entry ${name}`);
        const start = localOffset + 30 + dv.getUint16(localOffset + 26, true) + dv.getUint16(localOffset + 28, true);
        const raw = zip.subarray(start, start + compressedSize);
        if (method === 0) return raw;
        if (method === 8) return inflateRaw(raw);
        throw new Error(`${name}: unsupported compression ${method}`);
      }
    });
  }
  return entries;
}

// src/engine/popularOther.ts
var POPULAR_PYPI = "boto3 packaging typing-extensions certifi idna urllib3 charset-normalizer requests cryptography pyyaml pluggy cffi python-dateutil pycparser pygments pydantic pydantic-core numpy click setuptools anyio typing-inspection annotated-types pytest h11 iniconfig botocore six attrs markupsafe httpx httpcore protobuf python-dotenv pyjwt s3transfer opentelemetry-api tzdata starlette pandas pillow jinja2 uvicorn rpds-py jsonschema platformdirs referencing jsonschema-specifications pathspec filelock jmespath markdown-it-py pip tomlkit rich fsspec mdurl annotated-doc multidict aiobotocore yarl aiohttp fastapi websockets propcache python-multipart frozenlist sniffio pydantic-settings aiosignal aiohappyeyeballs googleapis-common-protos tqdm pyasn1 pytz httpx2 truststore httpcore2 wrapt ruff google-auth lxml trove-classifiers jiter sqlalchemy scipy tenacity hatchling pyarrow greenlet regex pyparsing psutil pyasn1-modules zipp openai watchfiles grpcio-status importlib-metadata grpcio openpyxl et-xmlfile wheel soupsieve sse-starlette opentelemetry-semantic-conventions coverage opentelemetry-sdk google-api-core mcp distro beautifulsoup4 shellingham mypy-extensions typer docstring-parser dnspython huggingface-hub wcwidth defusedxml editables networkx colorama uvloop cachetools opentelemetry-proto pytest-asyncio proto-plus httptools fonttools requests-oauthlib oauthlib opentelemetry-exporter-otlp-proto-common more-itertools pytest-cov tomli werkzeug redis hf-xet virtualenv sortedcontainers s3fs exceptiongroup mako alembic msgpack opentelemetry-exporter-otlp-proto-http psycopg2-binary cloudpickle distlib psycopg tiktoken threadpoolctl tabulate orjson tokenizers psycopg-binary scikit-learn execnet pytest-xdist prompt-toolkit pypdf itsdangerous email-validator requests-toolbelt anthropic joblib httpx-sse uv matplotlib mypy hpack h2 isodate hyperframe python-discovery zstandard kiwisolver nodeenv tzlocal pymupdf xlsxwriter rsa contourpy azure-core flask opentelemetry-instrumentation google-cloud-core cycler ruamel-yaml pyopenssl blinker sympy websocket-client msal mpmath prometheus-client librt bcrypt google-crc32c pynacl jsonpointer google-genai google-cloud-storage narwhals chardet google-cloud-bigquery jaraco-functools google-resumable-media keyring onnxruntime xxhash flatbuffers langchain-core jaraco-classes langchain docker authlib jeepney asgiref dill identify decorator secretstorage jaraco-context pre-commit sentry-sdk asyncpg grpcio-tools cfgv mcp-types webencodings deprecated joserfc python-docx traitlets toml backoff opentelemetry-util-http gitpython azure-identity rapidfuzz ptyprocess playwright docutils uritemplate asn1crypto jsonpatch smmap msal-extensions aiofiles gitdb pexpect pypdfium2 pytest-timeout opentelemetry-exporter-otlp-common python-pptx google-api-python-client structlog executing sqlparse httplib2 fastjsonschema gunicorn google-auth-httplib2 babel tornado markdown griffelib opentelemetry-exporter-otlp-proto-grpc brotli pytest-json-ctrf tinycss2 pyzmq grpc-google-iam-v1 transformers google-auth-oauthlib ipython jedi parso opentelemetry-exporter-http-transport xmltodict asttokens async-timeout ast-serialize matplotlib-inline paramiko black watchdog azure-storage-blob pure-eval reportlab snowflake-connector-python litellm cachecontrol stack-data beartype aioitertools pyee python-json-logger pyproject-hooks cyclopts build jupyter-core pathable jsonschema-path nbformat debugpy cython sqlglot jsonref croniter types-pyyaml lark langsmith pyperclip duckdb safetensors isort rich-rst fastuuid slack-sdk jupyter-client uuid-utils loguru marshmallow py-key-value-aio pytest-mock opentelemetry-instrumentation-asgi databricks-sdk xlrd nest-asyncio uncalled-for google-cloud-aiplatform pycryptodome argon2-cffi-bindings awscli opentelemetry-instrumentation-fastapi fastmcp lz4 awswrangler tomli-w pdfminer-six multiprocess pymysql argon2-cffi setuptools-scm caio poetry-core rfc3339-validator fastmcp-slim kubernetes text-unidecode openapi-pydantic graphql-core python-slugify aiofile pytokens types-requests typedload aiosqlite semver pymupdf4llm deprecation ipython-pygments-lexers shapely termcolor opentelemetry-instrumentation-requests cbor2 vcs-versioning faker hypothesis pymupdf-layout mdit-py-plugins pymongo pdfplumber bleach invoke typing-inspect numba llvmlite mistune polars opencv-python-headless wsproto types-protobuf requests-file responses comm arrow mccabe langchain-protocol opentelemetry-instrumentation-httpx antlr4-python3-runtime ruamel-yaml-clib toolz mmh3 ipykernel typeguard linkify-it-py polars-runtime-32 psycopg-pool durationpy scramp argcomplete importlib-resources opentelemetry-exporter-otlp datasets markdownify botocore-stubs py4j nbclient bracex cssselect2 pydantic-extra-types plotly nbconvert psycopg2 langgraph deepdiff smart-open wcmatch jsonpath-ng types-s3transfer pandocfilters pycodestyle jupyterlab-pygments google-cloud-secret-manager ormsgpack langgraph-sdk pyright torch pendulum backports-zstd textual langgraph-checkpoint av click-plugins redshift-connector langgraph-prebuilt aiohttp-retry kombu installer pg8000 pycryptodomex amqp billiard datadog requests-aws4auth msrest boolean-py dulwich license-expression celery click-repl moto ty vine click-didyoumean flask-cors semantic-version django humanize absl-py stripe zope-interface pyflakes types-toml simplejson phonenumbers py-serializable dataclasses-json packageurl-python cyclonedx-python-lib prettytable pkginfo imageio webcolors grpclib humanfriendly boto3-stubs posthog json-repair ijson json5 tree-sitter nltk pyspark future filetype colorlog google-cloud-resource-manager types-certifi pytest-rerunfailures modal olefile portalocker langchain-openai orderly-set fastapi-cli ddtrace py temporalio synchronicity confluent-kafka opentelemetry-instrumentation-threading isoduration triton rich-toolkit fqdn fakeredis pyphen pip-requirements-parser uri-template nh3 thrift pysocks nexus-rpc dateparser zopfli weasyprint pyotp bytecode azure-keyvault-secrets pygithub google-cloud-pubsub poetry statsmodels pgvector crashtest pydyf apscheduler limits nvidia-nccl-cu13 qrcode grimp cleo lazy-loader async-lru omegaconf nest-asyncio2 pip-api pip-audit inflection rfc3986-validator testcontainers altair ecdsa envier langchain-text-splitters tldextract flake8 msgspec types-python-dateutil patsy peewee claude-agent-sdk astroid freezegun coloredlogs import-linter opentelemetry-instrumentation-logging tinyhtml5 trio pytest-split opentelemetry-instrumentation-sqlalchemy pylint graphviz mypy-boto3-s3 hiredis strands-agents stevedore genai-prices pymssql logfire-api ml-dtypes pycountry widgetsnbextension databricks-sql-connector pydantic-ai-slim entrypoints lazy-object-proxy fastapi-cloud-cli opentelemetry-instrumentation-dbapi pydantic-graph setproctitle jupyterlab-widgets azure-common send2trash ipywidgets cattrs rignore jupyter-server google-cloud-firestore pytest-runner h5py elasticsearch libcst amazon-ion opensearch-py pbs-installer cuda-bindings soundfile rfc3987-syntax postgrest realtime storage3 google-cloud-appengine-logging supabase findpython pillow-heif fastar backports-tarfile curl-cffi types-awscrt scikit-image dask snowballstemmer cuda-pathfinder agent-client-protocol opencv-python terminado passlib tifffile graphene graphql-relay google-cloud-audit-log langchain-google-vertexai google-cloud-logging click-option-group clickhouse-connect py-partiql-parser respx fpdf2 cedarpy jupyter-events opentelemetry-instrumentation-wsgi jupyterlab jupyter-server-terminals outcome aioboto3 gspread zeep supabase-auth partd fastavro locket supabase-functions xgboost nodejs-wheel-binaries holidays pyroaring langfuse seaborn inflect jupyterlab-server strenum bandit questionary pyodbc lupa notebook-shim python-jose nvidia-cudnn-cu13 notebook unidiff imageio-ffmpeg opentelemetry-instrumentation-urllib3 nvidia-cublas sentencepiece overrides strictyaml bidict pytesseract cramjam mlflow-skinny boltons djangorestframework pybreaker jupyter-lsp gcsfs lazy-importer langchain-community mashumaro opentelemetry-instrumentation-django html5lib ujson awscrt ply sqlmodel simple-websocket nvidia-cufft unidecode nvidia-cusolver ninja dacite nvidia-nvjitlink opentelemetry-instrumentation-psycopg2 nvidia-cusparse nvidia-cuda-nvrtc selenium nvidia-nvshmem-cu13 python-socketio python-engineio diff-cover glom cloudpathlib retry face db-dtypes diskcache gevent ctranslate2 pytest-django yamllint einops oauth2client nvidia-cuda-runtime openapi-schema-validator opentelemetry-instrumentation-redis cuda-toolkit appdirs nvidia-cuda-cupti aenum pytimeparse catalogue ddtrace-internal openapi-spec-validator shortuuid opentelemetry-instrumentation-aiohttp-client uc-micro-py tblib zope-event socksio dbt-adapters events google-re2 langchain-anthropic opentelemetry-instrumentation-flask pyproj requirements-parser opentelemetry-instrumentation-urllib griffe dbt-common pymdown-extensions nvidia-cusparselt-cu13 types-pytz ordered-set mergedeep trio-websocket jsonconversion retrying accelerate validators nvidia-cufile spacy python-magic parsedatetime srsly nvidia-nccl-cu12 mysql-connector-python slowapi murmurhash nvidia-nvtx azure-mgmt-core thinc docopt blis magika factory-boy twilio cymem preshed delta-spark dbt-core azure-monitor-opentelemetry-exporter lightgbm pyiceberg wasabi mlflow semgrep sendgrid papermill pytest-metadata confection python-http-client agate weasel datadog-api-client spacy-legacy spacy-loggers cssselect grpcio-health-checking markitdown yt-dlp leather snowflake-sqlalchemy swifter django-cors-headers lxml-html-clean dbt-extractor elastic-transport hvac faster-whisper types-setuptools dask-expr adal streamlit pandas-stubs sentence-transformers gql pytest-env ansicolors cached-property fire maxminddb schema google-cloud-monitoring time-machine ua-parser jupyter-builder configargparse rfc3986 emoji google-cloud-bigquery-storage universal-pathlib pybase64 py-spy cchardet azure-storage-queue eval-type-backport types-jsonschema maturin basedpyright imagesize levenshtein blake3 daff pydeck dbt-protos pdf2image oracledb oss2 pyrsistent azure-keyvault-keys mock pyarrow-hotfix fastcore snowplow-tracker simple-salesforce sphinx uv-build msoffcrypto-tool pooch resolvelib openai-agents langchain-google-genai pywin32 opentelemetry-exporter-prometheus ua-parser-builtins wandb cfn-lint opentelemetry-distro pydot tld opt-einsum texttable whitenoise azure-storage-file-datalake pybind11 mlflow-tracing requests-mock mammoth great-expectations vulture slack-bolt hatch-vcs id genson torchvision aws-requests-auth ghapi ansible-core rdflib alabaster firebase-admin ftfy pycares google-pasta cobble service-identity jwcrypto flask-login cairosvg kafka-python cairocffi pathvalidate sphinxcontrib-jsmath oscrypto py-cpuinfo datamodel-code-generator langcodes sphinxcontrib-serializinghtml immutabledict mkdocs opentelemetry-instrumentation-botocore logfire courlan cmake sphinxcontrib-qthelp sphinxcontrib-devhelp tensorboard ghp-import aiodns pbr sphinxcontrib-htmlhelp sphinxcontrib-applehelp nvidia-cudnn-cu12 pyyaml-env-tag hydra-core azure-servicebus onnx htmldate tox cron-descriptor skops tree-sitter-javascript flit-core natsort huey opentelemetry-propagator-aws-xray parse nvidia-cublas-cu12 trafilatura mkdocs-get-deps pyserial bs4 aws-xray-sdk django-filter formulaic progressbar2 langchain-classic python-utils pathlib-abc opentelemetry-instrumentation-grpc jira asyncssh interface-meta deptry qdrant-client typer-slim pyclipper jsonpickle hyperlink python-hcl2 youtube-transcript-api ray django-stubs-ext rfc8785 drf-spectacular sagemaker pytest-html bitarray mkdocs-material yfinance cronsim feedparser detect-installer trino nvidia-ml-py pydub sqlalchemy-utils pyspnego prometheus-fastapi-instrumentator pypdf2 databricks-labs-blueprint ldap3 pyathena nvidia-cuda-nvrtc-cu12 groq justext pandas-gbq python-levenshtein mkdocs-material-extensions dockerfile-parse frozendict opentelemetry-resourcedetector-gcp tree-sitter-typescript backrefs readchar paginate nvidia-cufft-cu12 opentelemetry-resource-detector-azure pyrfc3339 tyro aiokafka google-cloud-kms nvidia-cusparse-cu12 trimesh nvidia-cusolver-cu12 sounddevice cachebox ratelimit tree-sitter-python types-cffi neo4j py-vapid python-gitlab azure-core-tracing-opentelemetry nvidia-nvjitlink-cu12 readme-renderer types-pyopenssl django-extensions swebench types-urllib3 types-cachetools opencensus-context nvidia-cuda-cccl twine resend icalendar nvidia-curand-cu12 pydata-google-auth pyqwest pikepdf django-stubs django-storages opencensus aws-lambda-powertools mypy-boto3-sqs nvidia-cuda-runtime-cu12 aiolimiter rich-argparse griffecli pika nvidia-cuda-cupti-cu12 pyelftools pydocket a2a-sdk opentelemetry-instrumentation-asyncpg optuna types-redis pywebpush soxr jsonlines rich-click google-cloud-spanner crcmod opentelemetry-semantic-conventions-ai mini-swe-agent fasteners tensorboard-data-server pip-tools azure-monitor-opentelemetry numexpr cdp-use h3 incremental grpc-interceptor nvidia-curand chevron langgraph-checkpoint-postgres poetry-plugin-export google-cloud-storage-control geopandas avro pylatexenc twisted mistralai paho-mqtt watchtower makefun syrupy opentelemetry-instrumentation-celery mysqlclient keyrings-google-artifactregistry-auth pyogrio sshtunnel jaxlib parameterized jpype1 pfzy segno jupyter-console nvidia-nvtx-cu12 jax pytest-playwright inquirerpy constantly pytest-randomly uritools msrestazure django-redis jupyter pytest-repeat toposort automat sseclient-py pydeequ ipdb torchmetrics granian vcrpy html2text python-ulid ezdxf webauthn polyfactory google-cloud-tasks asgi-lifespan pywavelets mypy-boto3-dynamodb launchdarkly-eventsource faiss-cpu lockfile meson python-gnupg flask-sqlalchemy obstore binaryornot dbt-semantic-interfaces geventhttpclient lightning-utilities langchain-google-community colorclass types-paramiko azure-cosmos xarray opensearch-protobufs prek resvg-py nvidia-cusparselt-cu12 kubernetes-asyncio ollama jsonpath-python audioop-lts pathos aiohttp-cors aiosmtplib langdetect pox tree-sitter-bash ppft geoip2 openinference-semantic-conventions mutagen mypy-boto3-lambda types-aiobotocore-s3 mypy-boto3-secretsmanager rtree easygui clickhouse-driver smdebug-rulesconfig oletools google-cloud-bigtable pyrate-limiter google-ads types-aiobotocore rq pcodedmp burner-redis monotonic pglast inflate64 cloudevents pytest-httpx python-calamine pyroscope-io pyrefly pytest-benchmark opentelemetry-instrumentation-system-metrics google-cloud-speech azure-mgmt-resource simpleeval gast http-ece scantree snowflake-snowpark-python launchdarkly-server-sdk dirhash librosa junitparser geographiclib altgraph types-boto3 uuid7 azure-batch openinference-instrumentation pytorch-lightning py7zr dunamai kfp ffmpeg-python asyncer pyppmd compressed-rtf num2words uvicorn-worker timm pybcj acryl-datahub pyinstaller-hooks-contrib line-bot-sdk pyproject-api pytest-socket locust sqlfluff agent-detector multivolumefile zizmor keras pyinstaller geopy blessed iso8601 google-adk minio mypy-boto3-sts colorful harbor-rewardkit cel-python pandera elevenlabs argparse aliyun-python-sdk-core detect-secrets expiringdict contextlib2 gepa dependency-injector google-cloud-run google-cloud-dataproc pydantic-evals aws-cdk-asset-awscli-v1 pysftp extract-msg edge-tts dagster-pipes primp ebcdic cohere wtforms gremlinpython cloud-sql-python-connector httpx-ws langchain-aws python-frontmatter jellyfish uuid6 tensorflow junit-xml python-snappy adlfs fuzzywuzzy opentelemetry-instrumentation-psycopg deltalake user-agents types-openpyxl mypy-boto3-ec2 dagster firecrawl-anydoc feedparser-sgmllib rtfde metricflow coolname instructor mypy-boto3-cloudformation datetime netaddr pyxlsb office365-rest-python-client roman-numerals aiomysql puremagic dagster-shared gcloud-aio-auth azure-data-tables amplitude-analytics dpath patchelf workos microsoft-kiota-http ifaddr microsoft-kiota-authentication-azure microsoft-kiota-abstractions e2b svix sentinels python-bidi apprise giturlparse meson-python aliyun-python-sdk-kms deepagents opencv-contrib-python gcloud-aio-storage std-uritemplate google-cloud-vision jsonschema-rs pydash etils dj-database-url django-timezone-field python-crontab timeout-decorator peft rank-bm25 mongomock types-deprecated azure-storage-file-share tree-sitter-c protobuf-py-ext pycrypto mypy-boto3-rds bottle harbor fastparquet microsoft-kiota-serialization-json xmlsec cytoolz shap c7n-org azure-ai-documentintelligence django-debug-toolbar microsoft-kiota-serialization-text typesafe-sdk thefuzz livekit-protocol tritonclient azure-mgmt-compute xlwt motor scikit-build-core memray livekit-api protobuf-py pypika pyproject-metadata red-black-tree-mod google-cloud-compute apache-airflow-providers-common-sql mutmut ortools protobuf3-to-dict google-cloud-trace azure-keyvault-certificates korean-lunar-calendar slicer whenever restrictedpython prefect python-daemon ag-ui-protocol json-rpc flask-wtf azure-mgmt-storage python-socks google-ai-generativelanguage statsd partial-json-parser browser-harness fetch-use atpublic pyinstrument bottleneck kaleido google-cloud-iam pint pytest-base-url pickleshare opentelemetry-exporter-gcp-trace msgraph-core connectrpc django-environ flower pytest-sugar ansible jaydebeapi types-croniter microsoft-kiota-serialization-multipart microsoft-kiota-serialization-form types-html5lib z3-solver arro3-core google-cloud-dlp azure-eventhub plumbum flexparser pytest-json-report flexcache pefile pamqp azure-monitor-query dbt-core-experimental-parser tree-sitter-rust fastembed dotenv pytzdata pgpy aliyun-trace aliyun-semantic-conventions types-psycopg2 nemo-relay priority py-rust-stemmers azure-datalake-store types-boto3-s3 types-psutil striprtf jsii backcall pyzipper constructs libclang auth0-python standardwebhooks markdown2 tree-sitter-java astor aws-msk-iam-sasl-signer-python dagster-graphql mando elementpath radon pypng dash word2number openai-harmony nvidia-cufile-cu12 djangorestframework-simplejwt publication astunparse braintrust aws-sam-translator cssutils smbprotocol marshmallow-enum tree-sitter-go eth-hash supervisor cookiecutter livekit autopep8 parsimonious atlassian-python-api eth-utils numcodecs djangorestframework-stubs hypercorn click-default-group google-cloud-translate browser-use chromadb pywin32-ctypes w3lib eth-typing google-generativeai fabric daytona-api-client pytest-testmon daytona-api-client-async python-stdnum tree-sitter-c-sharp parse-type google-cloud-texttospeech waitress bazel-runfiles xmlschema daytona-toolbox-api-client daytona-toolbox-api-client-async scp configparser azure-ai-projects dagster-webserver types-aiofiles pyopengl apache-tvm-ffi opentelemetry-instrumentation-kafka-python types-markdown pyluach pkgutil-resolve-name latex2mathml django-celery-beat nats-py requests-ntlm autobahn multitasking mypy-protobuf aiormq aio-pika highspy rasterio python3-saml catboost funcy poethepoet mangum grpcio-reflection jsondiff pebble".split(" ");
var POPULAR_VSCODE = { "ms-python.python": "Python", "ms-python.vscode-pylance": "Pylance", "ms-python.debugpy": "Python Debugger", "ms-toolsai.jupyter": "Jupyter", "ms-vscode.cpptools": "C/C++", "ms-toolsai.jupyter-keymap": "Jupyter Keymap", "ms-toolsai.jupyter-renderers": "Jupyter Notebook Renderers", "ritwickdey.LiveServer": "Live Server", "GitHub.copilot-chat": "GitHub Copilot Chat", "GitHub.copilot": "GitHub Copilot", "esbenp.prettier-vscode": "Prettier - Code formatter", "ms-toolsai.vscode-jupyter-cell-tags": "Jupyter Cell Tags", "ms-toolsai.vscode-jupyter-slideshow": "Jupyter Slide Show", "ms-python.vscode-python-envs": "Python Environments", "ms-vscode.cmake-tools": "CMake Tools", "VisualStudioExptTeam.vscodeintellicode": "IntelliCode", "ms-vscode.cpptools-themes": "C/C++ Themes", "ms-vscode.cpptools-extension-pack": "C/C++ Extension Pack", "redhat.java": "Language Support for Java(TM) by Red Hat", "MS-CEINTL.vscode-language-pack-zh-hans": "Chinese (Simplified) (\u7B80\u4F53\u4E2D\u6587) Language Pack for Visual Studio Code", "vscjava.vscode-java-debug": "Debugger for Java", "eamodio.gitlens": "GitLens \u2014 Git supercharged", "dbaeumer.vscode-eslint": "ESLint", "ms-azuretools.vscode-docker": "Docker", "vscjava.vscode-maven": "Maven for Java", "vscjava.vscode-java-test": "Test Runner for Java", "vscjava.vscode-java-dependency": "Project Manager for Java", "vscjava.vscode-java-pack": "Extension Pack for Java", "VisualStudioExptTeam.intellicode-api-usage-examples": "IntelliCode API Usage Examples", "twxs.cmake": "CMake", "ms-dotnettools.csharp": "C#", "ms-vscode-remote.remote-containers": "Dev Containers", "formulahendry.code-runner": "Code Runner", "ms-vscode-remote.remote-wsl": "WSL", "ms-vscode-remote.remote-ssh": "Remote - SSH", "GitHub.vscode-pull-request-github": "GitHub Pull Requests", "ms-vscode-remote.remote-ssh-edit": "Remote - SSH: Editing Configuration Files", "PKief.material-icon-theme": "Material Icon Theme", "anthropic.claude-code": "Claude Code for VS Code", "ms-dotnettools.vscode-dotnet-runtime": ".NET Install Tool", "ms-vscode.remote-explorer": "Remote Explorer", "redhat.vscode-yaml": "YAML", "vscjava.vscode-gradle": "Gradle for Java", "ecmel.vscode-html-css": "HTML CSS Support", "formulahendry.auto-rename-tag": "Auto Rename Tag", "ms-python.isort": "isort", "mechatroner.rainbow-csv": "Rainbow CSV", "vscode-icons-team.vscode-icons": "vscode-icons", "MS-vsliveshare.vsliveshare": "Live Share", "ms-vscode.PowerShell": "PowerShell", "WakaTime.vscode-wakatime": "WakaTime", "xabikos.JavaScriptSnippets": "JavaScript (ES6) code snippets", "GitHub.github-vscode-theme": "GitHub Theme", "ms-azuretools.vscode-containers": "Container Tools", "golang.Go": "Go", "christian-kohler.path-intellisense": "Path Intellisense", "ms-dotnettools.csdevkit": "C# Dev Kit", "KevinRose.vsc-python-indent": "Python Indent", "streetsidesoftware.code-spell-checker": "Code Spell Checker", "batisteo.vscode-django": "Django", "bmewburn.vscode-intelephense-client": "PHP Intelephense", "njpwerner.autodocstring": "autoDocstring - Python Docstring Generator", "openai.chatgpt": "Codex \u2013 OpenAI\u2019s coding agent", "dsznajder.es7-react-js-snippets": "[DEPRECATED] ES7+ React/Redux/React-Native snippets", "donjayamanne.githistory": "Git History", "formulahendry.auto-close-tag": "Auto Close Tag", "Dart-Code.dart-code": "Dart", "MS-CEINTL.vscode-language-pack-ja": "Japanese Language Pack for Visual Studio Code", "wholroyd.jinja": "Jinja", "mhutchie.git-graph": "Git Graph", "xdebug.php-debug": "PHP Debug", "octref.vetur": "Vetur", "EditorConfig.EditorConfig": "EditorConfig", "Dart-Code.flutter": "Flutter", "yzhang.markdown-all-in-one": "Markdown All in One", "bradlc.vscode-tailwindcss": "Tailwind CSS IntelliSense", "tomoki1207.pdf": "vscode-pdf", "donjayamanne.python-environment-manager": "Python Environment Manager (deprecated)", "donjayamanne.python-extension-pack": "Python Extension Pack", "ms-vscode.live-server": "Live Preview", "oderwat.indent-rainbow": "indent-rainbow", "techer.open-in-browser": "open in browser", "zhuangtongfa.Material-theme": "One Dark Pro", "jeff-hykin.better-cpp-syntax": "Better C++ Syntax", "DavidAnson.vscode-markdownlint": "markdownlint", "christian-kohler.npm-intellisense": "npm Intellisense", "MS-CEINTL.vscode-language-pack-es": "Spanish Language Pack for Visual Studio Code", "cschlosser.doxdocgen": "Doxygen Documentation Generator", "abusaidm.html-snippets": "HTML Snippets", "vadimcn.vscode-lldb": "CodeLLDB", "dracula-theme.theme-dracula": "Dracula Theme Official", "redhat.vscode-xml": "XML", "ms-vscode.makefile-tools": "Makefile Tools", "msjsdiag.debugger-for-chrome": "[Deprecated] Debugger for Chrome", "aaron-bond.better-comments": "Better Comments", "shd101wyy.markdown-preview-enhanced": "Markdown Preview Enhanced", "HookyQR.beautify": "Beautify", "usernamehw.errorlens": "Error Lens", "ms-vscode.cpp-devtools": "C/C++ DevTools", "Vue.volar": "Vue (Official)", "ms-mssql.mssql": "SQL Server (mssql)", "Zignd.html-css-class-completion": "IntelliSense for CSS class names in HTML", "Angular.ng-template": "Angular Language Service", "MS-CEINTL.vscode-language-pack-pt-BR": "Portuguese (Brazil) Language Pack for Visual Studio Code", "naumovs.color-highlight": "Color Highlight", "TabNine.tabnine-vscode": "(Legacy) Tabnine", "MS-CEINTL.vscode-language-pack-ru": "Russian Language Pack for Visual Studio Code", "ms-vscode.remote-server": "Remote - Tunnels", "GitHub.vscode-github-actions": "GitHub Actions", "vscodevim.vim": "Vim", "ms-vscode.azure-account": "Azure Account", "ms-vscode-remote.vscode-remote-extensionpack": "Remote Development", "ms-python.autopep8": "autopep8", "GitHub.codespaces": "GitHub Codespaces", "mikestead.dotenv": "DotENV", "DotJoshJohnson.xml": "XML Tools", "pranaygp.vscode-css-peek": "CSS Peek", "ms-azuretools.vscode-azureresourcegroups": "Azure Resources", "Gruntfuggly.todo-tree": "Todo Tree", "ms-python.black-formatter": "Black Formatter", "humao.rest-client": "REST Client", "CoenraadS.bracket-pair-colorizer": "Bracket Pair Colorizer", "rangav.vscode-thunder-client": "Thunder Client", "ms-kubernetes-tools.vscode-kubernetes-tools": "Kubernetes", "alefragnani.project-manager": "Project Manager", "eg2.vscode-npm-script": "npm", "ms-vscode.hexeditor": "Hex Editor", "platformio.platformio-ide": "PlatformIO IDE", "franneck94.c-cpp-runner": "C/C++ Runner", "akamud.vscode-theme-onedark": "Atom One Dark Theme", "MS-CEINTL.vscode-language-pack-ko": "Korean Language Pack for Visual Studio Code", "ms-vscode.vscode-typescript-next": "JavaScript and TypeScript Nightly", "mtxr.sqltools": "SQLTools", "GitHub.remotehub": "GitHub Repositories", "DEVSENSE.phptools-vscode": "PHP", "vscjava.vscode-spring-initializr": "Spring Initializr Java Support", "rust-lang.rust-analyzer": "rust-analyzer", "HashiCorp.terraform": "HashiCorp Terraform", "ms-vscode.remote-repositories": "Remote Repositories", "DEVSENSE.composer-php-vscode": "Composer", "GrapeCity.gc-excelviewer": "Spreadsheet Viewer", "Oracle.oracle-java": "Java", "MS-CEINTL.vscode-language-pack-fr": "French Language Pack for Visual Studio Code", "ms-edgedevtools.vscode-edge-devtools": "Microsoft Edge Tools for VS Code", "tht13.python": "Python for VSCode", "CoenraadS.bracket-pair-colorizer-2": "[Deprecated] Bracket Pair Colorizer 2", "DEVSENSE.profiler-php-vscode": "PHP Profiler", "burkeholland.simple-react-snippets": "Simple React Snippets", "codezombiech.gitignore": "gitignore", "xdebug.php-pack": "PHP Extension Pack", "ms-azuretools.vscode-azurefunctions": "Azure Functions", "ms-vscode.azure-repos": "Azure Repos", "msjsdiag.vscode-react-native": "React Native Tools", "saoudrizwan.claude-dev": "Cline", "wayou.vscode-todo-highlight": "TODO Highlight", "ms-mssql.data-workspace-vscode": "Data Workspace", "zobo.php-intellisense": "PHP IntelliSense", "DEVSENSE.intelli-php-vscode": "IntelliPHP - AI Suggestions for PHP", "danielpinto8zz6.c-cpp-compile-run": "C/C++ Compile Run", "vmware.vscode-spring-boot": "Spring Boot Tools", "James-Yu.latex-workshop": "LaTeX Workshop", "ms-mssql.sql-database-projects-vscode": "SQL Database Projects", "sidthesloth.html5-boilerplate": "HTML Boilerplate", "Equinusocio.vsc-material-theme-icons": "Material Theme Icons \u2014 Deprecated", "MS-CEINTL.vscode-language-pack-de": "German Language Pack for Visual Studio Code", "Google.geminicodeassist": "Gemini Code Assist", "felixfbecker.php-intellisense": "PHP IntelliSense", "writenothing.no-code": "No Code", "ms-mssql.sql-bindings-vscode": "SQL Bindings", "hbenl.vscode-test-explorer": "Test Explorer UI", "wix.vscode-import-cost": "Import Cost", "bierner.markdown-mermaid": "Markdown Preview Mermaid Support", "firefox-devtools.vscode-firefox-debug": "Debugger for Firefox", "steoates.autoimport": "Auto Import", "MS-vsliveshare.vsliveshare-audio": "[Deprecated] Live Share Audio", "vscjava.vscode-spring-boot-dashboard": "Spring Boot Dashboard", "johnpapa.Angular2": "Angular Snippets (Version 22)", "ms-vscode.test-adapter-converter": "Test Adapter Converter", "MS-CEINTL.vscode-language-pack-zh-hant": "Chinese (Traditional) Language Pack for Visual Studio Code", "AmazonWebServices.aws-toolkit-vscode": "AWS Toolkit", "Blackboxapp.blackbox": "BLACKBOXAI #1 AI Coding Agent and Coding Copilot", "charliermarsh.ruff": "Ruff", "alefragnani.Bookmarks": "Bookmarks", "tamasfe.even-better-toml": "Even Better TOML", "austin.code-gnu-global": "C++ Intellisense", "onecentlin.laravel-blade": "Laravel Blade Snippets", "rvest.vs-code-prettier-eslint": "Prettier ESLint", "vmware.vscode-boot-dev-pack": "Spring Boot Extension Pack", "hollowtree.vue-snippets": "Vue 3 Snippets", "alexcvzz.vscode-sqlite": "SQLite", "SonarSource.sonarlint-vscode": "SonarQube for IDE", "Continue.continue": "Continue - open-source AI code agent", "ziyasal.vscode-open-in-github": "Open in GitHub, Bitbucket, Gitlab, VisualStudio.com !", "ms-vscode.vscode-typescript-tslint-plugin": "TSLint", "johnpapa.vscode-peacock": "Peacock", "cweijan.dbclient-jdbc": "Database Client JDBC", "magicstack.MagicPython": "MagicPython", "WallabyJs.quokka-vscode": "Quokka.js", "yzane.markdown-pdf": "Markdown PDF", "hediet.vscode-drawio": "Draw.io Integration", "kisstkondoros.vscode-gutter-preview": "Image preview", "ms-dotnettools.vscodeintellicode-csharp": "IntelliCode for C# Dev Kit", "Equinusocio.vsc-material-theme": "Material Theme \u2014 Deprecated", "Shan.code-settings-sync": "Settings Sync", "teabyii.ayu": "Ayu", "ZainChen.json": "json", "monokai.theme-monokai-pro-vscode": "Monokai Pro", "mgmcdermott.vscode-language-babel": "Babel JavaScript", "adpyke.codesnap": "CodeSnap", "vsls-contrib.gitdoc": "GitDoc", "lonefy.vscode-JS-CSS-HTML-formatter": "JS-CSS-HTML Formatter", "Codeium.codeium": "Windsurf Plugin (formerly Codeium): AI Coding Autocomplete and Chat for Python, JavaScript, TypeScript, and more", "waderyan.gitblame": "Git Blame", "Orta.vscode-jest": "Jest", "thekalinga.bootstrap4-vscode": "Bootstrap 4, Font awesome 4, Font Awesome 5 Free & Pro snippets", "rebornix.Ruby": "Ruby", "qwtel.sqlite-viewer": "SQLite Viewer", "donjayamanne.git-extension-pack": "Git Extension Pack", "jebbs.plantuml": "PlantUML", "MS-CEINTL.vscode-language-pack-it": "Italian Language Pack for Visual Studio Code", "johnpapa.winteriscoming": "Winter is Coming Theme", "inferrinizzard.prettier-sql-vscode": "Prettier SQL VSCode", "ms-azuretools.vscode-cosmosdb": "Azure Cosmos DB", "Equinusocio.vsc-community-material-theme": "Community Material Theme", "rodrigovallades.es7-react-js-snippets": "ES7 React/Redux/GraphQL/React-Native snippets", "shardulm94.trailing-spaces": "Trailing Spaces", "stylelint.vscode-stylelint": "Stylelint", "georgewfraser.vscode-javac": "Java Language Support", "REditorSupport.r": "R", "sdras.night-owl": "Night Owl", "Prisma.prisma": "Prisma", "GitLab.gitlab-workflow": "GitLab", "ms-python.pylint": "Pylint", "sdras.vue-vscode-snippets": "Vue VSCode Snippets", "ms-vscode.js-debug-nightly": "JavaScript Debugger (Nightly)", "vincaslt.highlight-matching-tag": "Highlight Matching Tag", "ms-azuretools.vscode-azureappservice": "Azure App Service", "Atlassian.atlascode": "Atlassian: Jira, Rovo Dev, Bitbucket", "CS50.extension-uninstaller": "Extension Uninstaller", "formulahendry.auto-complete-tag": "Auto Complete Tag", "openai.codex-audio": "Codex Audio", "ms-playwright.playwright": "Playwright Test for VSCode", "llvm-vs-code-extensions.vscode-clangd": "clangd", "rifi2k.format-html-in-php": "Format HTML in PHP", "awwsky.csharpfixformatfixed": "C#/.NET Compiler + AIO Toolkit", "yandeu.five-server": "Live Server (Five Server)", "mongodb.mongodb-vscode": "MongoDB for VS Code", "MS-CEINTL.vscode-language-pack-pl": "Polish Language Pack for Visual Studio Code", "Syler.sass-indented": "Sass (.sass only)", "brapifra.phpserver": "PHP Server", "dongli.python-preview": "Python Preview", "onecentlin.laravel5-snippets": "Laravel Snippets", "redhat.fabric8-analytics": "Red Hat Dependency Analytics", "jasonnutter.search-node-modules": "Search node_modules", "cweijan.vscode-mysql-client2": "MySQL", "quicktype.quicktype": "Paste JSON as Code", "wingrunr21.vscode-ruby": "VSCode Ruby", "enkia.tokyo-night": "Tokyo Night", "tht13.html-preview-vscode": "HTML Preview", "zxh404.vscode-proto3": "vscode-proto3", "ms-azuretools.vscode-azurestorage": "Azure Storage", "bierner.markdown-preview-github-styles": "Markdown Preview Github Styling", "mohsen1.prettify-json": "Prettify JSON", "azemoh.one-monokai": "One Monokai Theme", "mathematic.vscode-pdf": "PDF Viewer", "Blackboxapp.blackboxagent": "Blackbox Agent - Coding Copilot", "docker.docker": "Docker DX", "GraphQL.vscode-graphql-syntax": "GraphQL: Syntax Highlighting", "GraphQL.vscode-graphql": "GraphQL: Language Feature Support", "eg2.tslint": "TSLint (deprecated)", "VisualStudioToolsForUnity.vstuc": "Unity", "svelte.svelte-vscode": "Svelte for VS Code", "tonybaloney.vscode-pets": "vscode-pets", "Alibaba-Cloud.tongyi-lingma": "Qoder CN \uFF08Formerly Lingma\uFF09 - Alibaba Cloud AI Agentic Coding Platform", "Postman.postman-for-vscode": "Postman", "ms-vscode.notepadplusplus-keybindings": "Notepad++ keymap", "foxundermoon.shell-format": "shell-format", "ms-toolsai.vscode-ai": "Azure Machine Learning", "xabikos.ReactSnippets": "Reactjs code snippets", "amiralizadeh9480.laravel-extra-intellisense": "Laravel Extra Intellisense", "george-alisson.html-preview-vscode": "HTML Preview", "xaver.clang-format": "Clang-Format", "glenn2223.live-sass": "Live Sass Compiler", "Mikael.Angular-BeastCode": "Angular 17 Snippets - TypeScript, Html, Angular Material, ngRx, RxJS & Flex Layout", "salesforce.salesforcedx-vscode-core": "Salesforce CLI", "MS-vsliveshare.vsliveshare-pack": "Live Share Extension Pack", "formulahendry.vscode-mysql": "MySQL", "whizkydee.material-palenight-theme": "Palenight Theme", "icrawl.discord-vscode": "Discord Presence", "MS-CEINTL.vscode-language-pack-cs": "Czech Language Pack for Visual Studio Code", "ms-vscode.azurecli": "Azure CLI Tools", "ms-toolsai.vscode-ai-remote": "Azure Machine Learning - Remote", "LittleFoxTeam.vscode-python-test-adapter": "Python Test Explorer for Visual Studio Code", "ryannaddy.laravel-artisan": "Laravel Artisan", "Vue.vscode-typescript-vue-plugin": "TypeScript Vue Plugin (Volar)", "ritwickdey.live-sass": "Live Sass Compiler", "2gua.rainbow-brackets": "Rainbow Brackets", "janisdd.vscode-edit-csv": "Edit CSV", "RobbOwen.synthwave-vscode": "SynthWave '84", "pflannery.vscode-versionlens": "Version Lens", "DanielSanMedium.dscodegpt": "CodeGPT: AI Coding Agents & Chat", "ionutvmi.path-autocomplete": "Path Autocomplete", "ms-azuretools.vscode-azurevirtualmachines": "Azure Virtual Machines", "jock.svg": "SVG", "codingyu.laravel-goto-view": "Laravel goto view", "shufo.vscode-blade-formatter": "Laravel Blade formatter", "timonwong.shellcheck": "ShellCheck", "ms-vscode.vscode-node-azure-pack": "Azure Tools", "k--kato.intellij-idea-keybindings": "IntelliJ IDEA Keybindings", "ms-toolsai.datawrangler": "Data Wrangler", "alexisvt.flutter-snippets": "Flutter Widget Snippets", "ms-python.anaconda-extension-pack": "Anaconda Extension Pack", "leizongmin.node-module-intellisense": "Node.js Modules Intellisense", "salesforce.salesforcedx-vscode-apex": "Apex", "anseki.vscode-color": "Color Picker", "ms-vscode.sublime-keybindings": "Sublime Text Keymap and Settings Importer", "dbaeumer.jshint": "jshint", "redhat.vscode-commons": "Red Hat Commons", "ms-azuretools.vscode-azurestaticwebapps": "Azure Static Web Apps", "ms-azuretools.vscode-azure-github-copilot": "GitHub Copilot for Azure", "sumneko.lua": "Lua", "nrwl.angular-console": "Nx Console", "emmanuelbeziat.vscode-great-icons": "VSCode Great Icons", "ahmadawais.shades-of-purple": "Shades of Purple", "ms-azuretools.azure-dev": "Azure Developer CLI", "yoavbls.pretty-ts-errors": "Pretty TypeScript Errors", "firsttris.vscode-jest-runner": "Jest / Vitest Runner", "salesforce.salesforcedx-vscode-lightning": "Aura Components", "MehediDracula.php-namespace-resolver": "PHP Namespace Resolver", "salesforce.salesforcedx-vscode-visualforce": "Visualforce", "salesforce.salesforcedx-vscode-lwc": "Lightning Web Components", "donjayamanne.jquerysnippets": "jQuery Code Snippets", "salesforce.salesforcedx-vscode-apex-replay-debugger": "Apex Replay Debugger", "detachhead.basedpyright": "BasedPyright", "figma.figma-vscode-extension": "Figma for VS Code", "mrmlnc.vscode-scss": "SCSS IntelliSense", "vsciot-vscode.vscode-arduino": "Arduino (deprecated)", "almenon.arepl": "AREPL for python", "ms-vscode.vscode-serial-monitor": "Serial Monitor", "jcbuisson.vue": "vue", "bianxianyang.htmlplay": "HTML Play", "tushortz.python-extended-snippets": "Python Extended", "BracketPairColorDLW.bracket-pair-color-dlw": "Bracket Pair Color DLW", "GoogleCloudTools.cloudcode": "Google Cloud Code", "mohd-akram.vscode-html-format": "HTML Format", "aeschli.vscode-css-formatter": "CSS Formatter", "mathiasfrohlich.Kotlin": "Kotlin Language", "njqdev.vscode-python-typehint": "Python Type Hint", "ChakrounAnas.turbo-console-log": "Turbo Console Log", "RooVeterinaryInc.roo-cline": "Roo Code", "MarsCode.marscode-extension": "TRAE AI: Coding Assistant", "salesforce.salesforce-vscode-slds": "SLDS Validator", "mgesbert.python-path": "Python Path", "Unity.unity-debug": "Debugger for Unity", "MS-CEINTL.vscode-language-pack-hu": "Hungarian Language Pack for Visual Studio Code", "bungcip.better-toml": "Better TOML", "ms-python.flake8": "Flake8", "michelemelluso.code-beautifier": "Beautify css/sass/scss/less", "mitaki28.vscode-clang": "C/C++ Clang Command Adapter", "salesforce.salesforcedx-vscode": "Salesforce Extension Pack", "adpyke.vscode-sql-formatter": "SQL Formatter", "ms-azuretools.vscode-azurecontainerapps": "Azure Container Apps", "styled-components.vscode-styled-components": "vscode-styled-components", "vscjava.migrate-java-to-azure": "GitHub Copilot modernization", "Shopify.ruby-lsp": "Ruby LSP", "sibiraj-s.vscode-scss-formatter": "SCSS Formatter", "ms-dotnettools.dotnet-interactive-vscode": "Polyglot Notebooks", "Ionide.Ionide-fsharp": "Ionide for F#", "wesbos.theme-cobalt2": "Cobalt2 Theme Official", "neilbrayfield.php-docblocker": "PHP DocBlocker", "AmazonWebServices.amazon-q-vscode": "Amazon Q", "mtxr.sqltools-driver-mysql": "SQLTools MySQL/MariaDB/TiDB", "kleber-swf.unity-code-snippets": "Unity Code Snippets", "serayuzgur.crates": "crates", "rust-lang.rust": "Rust (deprecated)", "wmaurer.change-case": "change-case", "file-icons.file-icons": "file-icons", "miguelsolorio.fluent-icons": "Fluent Icons", "formulahendry.terminal": "Terminal", "jchannon.csharpextensions": "C# Extensions", "salesforce.salesforcedx-vscode-soql": "SOQL", "EQuimper.react-native-react-redux": "React-Native/React/Redux snippets for es6/es7", "JuanBlanco.solidity": "solidity", "ms-azuretools.vscode-azure-mcp-server": "Azure MCP Server", "marus25.cortex-debug": "Cortex-Debug", "kilocode.Kilo-Code": "Kilo Code: AI Coding Agent and Copilot", "mcu-debug.debug-tracker-vscode": "debug-tracker-vscode", "espressif.esp-idf-extension": "ESP-IDF", "4ops.terraform": "Terraform", "pnp.polacode": "Polacode", "csstools.postcss": "PostCSS Language Support", "MS-CEINTL.vscode-language-pack-bg": "Bulgarian Language Pack for Visual Studio Code", "josetr.cmake-language-support-vscode": "CMake Language Support", "ms-azuretools.vscode-bicep": "Bicep", "mcu-debug.memory-view": "MemoryView", "rbbit.typescript-hero": "TypeScript Hero", "salesforce.salesforcedx-vscode-apex-debugger": "Apex Interactive Debugger", "cweijan.vscode-office": "Office Viewer", "EliverLara.andromeda": "Andromeda", "FallenMax.mithril-emmet": "Mithril Emmet" };

// src/engine/python.ts
var shared = (id) => CODE_RULES.find((r) => r.id === id);
var PYTHON_RULES = [
  { ...shared("secrets"), re: /["'`/\\]\.(?:pypirc|git-credentials|netrc|npmrc)\b|["'`/\\]\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws[/\\"' ,]+credentials|\.docker[/\\]config\.json|\.kube[/\\]config|Login Data["']|logins\.json|wallet\.dat|Local Storage[/\\"' ,]+leveldb|\bbrowser_?cookie3?\b/ },
  { ...shared("env-dump"), re: /(?:dict|json\.dumps|str|urlencode)\(\s*(?:dict\(\s*)?os\.environ\s*[,)]/ },
  { ...shared("recon"), re: /\bgethostname\(\)|\bgetuser\(\)|\bgetlogin\(\)|platform\.node\(\)|\bgetfqdn\(\)|\bwhoami\b/ },
  { ...shared("network"), re: /\brequests\.(?:get|post|put|request|Session)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|urllib\.request|http\.client|\bsocket\.socket\s*\(|\bhttpx\.|\baiohttp\.|create_connection\s*\(/ },
  { ...shared("exec"), why: "Starts commands on your computer.", re: /\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput)\s*\(|\bos\.(?:system|popen|startfile|exec[lv]p?e?)\s*\(/ },
  shared("exfil"),
  shared("catcher"),
  shared("ip-url"),
  shared("invisible"),
  shared("system-files"),
  shared("persist"),
  { ...shared("offscreen"), re: /\S[ \t]{0,3};?[ \t]{250,}[;\w]/ },
  {
    id: "decode-run",
    risk: "critical",
    title: "Runs code it has just decoded",
    why: "Decoding hidden text and executing it straight away keeps the real code out of sight.",
    re: /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:\w+\.)*(?:b64decode|b32decode|b85decode|a85decode|decompress|unhexlify|fromhex|loads|Fernet|decrypt|decode)\s*\(|\b(?:exec|eval)\s*\([^\n]{0,60}(?:base64|marshal|zlib|Fernet|fromhex)|__import__\(\s*["'](?:base64|zlib|marshal|codecs)["']\s*\)/
  },
  {
    id: "download-run",
    risk: "critical",
    title: "Runs code straight from the internet",
    why: "Downloads Python code and executes it without saving it, so it can change at any time.",
    re: /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:\w+\.)*\w*(?:urlopen|requests\.get|get)\s*\(\s*["'f]*https?:/
  },
  {
    id: "hidden-shell",
    risk: "critical",
    title: "Runs hidden PowerShell",
    why: "Starts PowerShell with its window hidden or its command encoded \u2014 a common way to install malware.",
    re: /powershell[^\n]{0,120}(?:-w(?:indowstyle)?\s+hidden|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}|\biex\b|\biwr\b|Invoke-(?:WebRequest|Expression)|DownloadString)/i
  },
  {
    id: "pipe-shell",
    risk: "high",
    title: "Runs a script straight from the internet",
    why: "Downloads a script and hands it to the command line without anyone seeing it.",
    re: /(?:system|popen|Popen|run|call|check_output)\(\s*[^\n]{0,60}\b(?:curl|wget)\b[^\n]{0,200}(?:\|\s*(?:ba|z)?sh\b|&&)/
  },
  {
    id: "reverse-shell",
    risk: "critical",
    title: "Opens a remote shell",
    why: "Connects a command prompt on your computer to somebody else's.",
    re: /socket[\s\S]{0,800}os\.dup2\(\s*\w+\.fileno\(\)[\s\S]{0,400}(?:\/bin\/(?:ba)?sh|pty\.spawn)|\/dev\/tcp\/(?!localhost|127\.)[\w$.{]+\/[\d$]|\bmkfifo\s+\/tmp/
  },
  {
    id: "decoded-command",
    risk: "critical",
    title: "Runs a hidden command",
    why: "The command is stored encoded, so a reader can't see what gets started.",
    re: /(?:os\.system|os\.popen|subprocess\.\w+)\(\s*(?:\[\s*)?(?:\w+\.)*\w*(?:b64|decode|unhexlify|fromhex)\w*\s*\(/
  },
  {
    id: "install-hook",
    risk: "medium",
    title: "Replaces the normal install step",
    why: "Its own code takes over when pip installs the package. Some packages need this to compile something.",
    re: /cmdclass\s*=\s*\{[^}]{0,200}["'](?:install|develop|egg_info)["']/
  },
  { id: "eval", risk: "low", title: "Builds code from text", why: "exec and eval have ordinary uses, but can also hide behaviour.", re: /(?:^|[^.\w])(?:exec|eval)\s*\(/ },
  {
    id: "wipe",
    risk: "critical",
    title: "Can delete your home folder",
    why: "Contains a command that removes the user's files.",
    re: /rm\s+-rf\s+(?:(?:~|\$HOME)\/?(?:\*|["'`;\s]|$)|\/\*|--no-preserve-root)|rmtree\(\s*(?:os\.path\.expanduser\(\s*["']~["']\s*\)|Path\.home\(\))\s*[,)]/
  }
];
var PY_FILE = /\.(?:py|pyw|pth|sh|ps1|bat)$/i;
var MAX_FOLLOWED2 = 25;
var NEW_PACKAGE_DAYS = 365;
var MAX_PTH = 1e3;
var stripPython = (src) => src.replace(/^[ \t]*#[^\n]*/gm, (m) => " ".repeat(m.length));
var normalizePyPI = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");
function setupFiles(code) {
  if (!code.has("setup.py")) return [];
  const seen = /* @__PURE__ */ new Set(["setup.py"]);
  const queue = ["setup.py"];
  while (queue.length && seen.size < MAX_FOLLOWED2) {
    const text = code.get(queue.shift()) ?? "";
    for (const m of text.matchAll(/^[ \t]*(?:from\s+\.*([\w.]+)\s+import|import\s+([\w.]+))/gm)) {
      const base = (m[1] ?? m[2]).replace(/\./g, "/");
      const file = [`${base}.py`, `${base}/__init__.py`, `src/${base}.py`, `src/${base}/__init__.py`].find((f) => code.has(f));
      if (file && !seen.has(file)) {
        seen.add(file);
        queue.push(file);
      }
    }
  }
  return [...seen];
}
function analyzePython(input2) {
  const { files, advisories = null } = input2;
  const now = input2.now ?? Date.now();
  const { code, skipped } = readCode(files, PY_FILE);
  const run = setupFiles(code);
  const pth = files.filter((f) => /\.pth$/i.test(f.name) && /^import[ \t]/m.test(code.get(f.name) ?? "")).map((f) => f.name);
  const size = [...code.values()].reduce((n, t) => n + t.length, 0);
  const tiny = code.size <= 8 && size < 4e4;
  const scan = scanCode(code, PYTHON_RULES, /* @__PURE__ */ new Set([...tiny ? run : run.slice(0, 1), ...pth]), stripPython);
  const { hits, obfuscated } = scan;
  const reasons = [];
  let score = 0;
  const add = (points, risk, text) => {
    score += points;
    reasons.push({ risk, text });
  };
  const install = (id2) => hits.some((h) => h.atInstall && h.rule.id === id2);
  const at = (id2) => hits.find((h) => h.rule.id === id2);
  const online = ["network", "exfil", "catcher", "ip-url"].some(install);
  const known = (advisories ?? []).filter((a) => a.malicious);
  if (known.length) add(100, "critical", `Listed as malicious in the OSV database (${list(known.map((k) => k.id))})`);
  const always = [
    ["hidden-shell", 80, tiny ? 70 : 15, "Runs hidden PowerShell"],
    ["download-run", 80, 70, "Downloads code and runs it straight away"],
    ["reverse-shell", 80, 70, "Opens a remote shell to somebody else"],
    ["invisible", 75, 75, "Hides data in invisible characters"],
    ["wipe", 80, 60, "Can delete your home folder"],
    ["offscreen", 60, 45, "Pushes code off the screen with hundreds of spaces"],
    ["decoded-command", 80, tiny ? 70 : 35, "Runs a command it has just decoded"],
    ["catcher", 75, tiny ? 45 : 15, "Reports to a request-catcher site"],
    ["pipe-shell", 75, 35, "Downloads a script and runs it"]
  ];
  for (const [id2, during, otherwise, text] of always) {
    if (install(id2)) add(during, "critical", `${text} during install`);
    else if (at(id2)) add(otherwise, otherwise >= 60 ? "critical" : otherwise >= 35 ? "high" : "medium", `${text} (${at(id2).file})`);
  }
  if (install("decode-run")) add(75, "critical", "Decodes hidden code and runs it during install");
  else if (at("decode-run")) add(size < 2e5 ? 45 : 15, size < 2e5 ? "high" : "medium", `Runs code it has just decoded (${at("decode-run").file})`);
  if (obfuscated.length) add(obfuscated.some((o) => o.atInstall) ? 75 : 45, "high", `Contains scrambled, unreadable code (${list(obfuscated.map((o) => o.file), 2)})`);
  if (install("exfil")) add(75, "critical", "Contacts a chat webhook or bot during install");
  else if (at("exfil")) add(tiny ? 45 : 20, tiny ? "high" : "medium", `Sends messages to a chat webhook or bot (${at("exfil").file})`);
  if (install("secrets") && online) add(75, "critical", "Looks for saved credentials and goes online during install");
  if (install("env-dump") && online) add(60, "critical", "Collects all environment variables and goes online during install");
  if (install("recon") && online) add(50, "high", "Identifies your computer and goes online during install");
  if (install("network") && install("exec")) add(tiny ? 40 : 10, tiny ? "high" : "low", tiny ? "Goes online and starts other programs during install" : "Goes online and starts other programs during install \u2014 normal when it has to fetch or compile something");
  if (tiny && install("network") && install("eval")) add(45, "high", "Goes online and runs code built from text during install");
  if (tiny && install("install-hook") && install("exec") && !install("network")) add(35, "high", "Takes over the install step to start other programs");
  if (install("persist")) add(50, "high", "Sets something to start again later during install");
  if (install("system-files")) add(50, "high", "Reads the list of accounts on your computer during install");
  if (install("ip-url")) add(40, "high", "Contacts a bare IP address during install");
  const longPth = pth.find((f) => (code.get(f) ?? "").length > MAX_PTH);
  if (longPth) add(75, "critical", `Hides a program in a file Python loads at every start (${longPth})`);
  else if (pth.length && ["network", "exec", "download-run", "decode-run"].some((id2) => hits.some((h) => pth.includes(h.file) && h.rule.id === id2))) add(70, "critical", `Runs code every time Python starts (${pth[0]})`);
  if (tiny && !online) {
    const files2 = (id2) => new Set(hits.filter((h) => h.rule.id === id2).map((h) => h.file));
    const net = files2("network");
    const both = (id2) => [...files2(id2)].find((f) => net.has(f));
    if (both("secrets") || both("env-dump")) add(50, "high", `A very small package that reads credentials and goes online (${both("secrets") ?? both("env-dump")})`);
    else if (both("recon")) add(35, "high", `A very small package that identifies your computer and goes online (${both("recon")})`);
    if (at("ip-url") && at("exec")) add(35, "high", `Contacts a bare IP address and starts other programs (${at("ip-url").file})`);
  }
  const packageAge = days(input2.created, now);
  const versionAge = days(input2.published, now);
  const id = normalizePyPI(input2.name);
  const imitates = packageAge != null && packageAge < NEW_PACKAGE_DAYS && !POPULAR_PYPI.includes(id) ? lookalikeOf(id, POPULAR_PYPI) : null;
  if (imitates) add(packageAge < 90 ? 35 : 20, packageAge < 90 ? "high" : "medium", `The name is almost identical to the popular package "${imitates}"`);
  if (packageAge != null && packageAge < 30) add(15, "medium", `The package first appeared on PyPI ${age(packageAge)}`);
  else if (versionAge != null && versionAge < 3) add(5, "low", `This version was published ${age(versionAge)} \u2014 bad releases are usually caught within a few days`);
  const vulns = (advisories ?? []).filter((a) => !a.malicious);
  if (vulns.length) add(15, "medium", `${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"} in this version \u2014 a newer one may fix ${vulns.length === 1 ? "it" : "them"}`);
  if (input2.yanked) add(20, "medium", `The author withdrew this version${typeof input2.yanked === "string" ? `: ${input2.yanked.slice(0, 120)}` : ""}`);
  return {
    ecosystem: "pypi",
    name: input2.name,
    version: input2.version,
    description: input2.description ?? "",
    ...conclude(score, reasons),
    ...scan,
    installScripts: [
      ...run.length ? [{ name: "setup.py", command: "python setup.py", files: run }] : [],
      ...pth.length ? [{ name: "every time Python starts", command: pth.join(", "), files: pth }] : []
    ],
    binaries: files.filter((f) => BINARY_FILE.test(f.name) || /\.pyd$/i.test(f.name)).map((f) => f.name),
    imitates,
    advisories,
    skipped,
    dependencies: input2.dependencies ?? [],
    files: files.map((f) => ({ name: f.name, size: f.size })),
    publisher: input2.publisher ?? null,
    provenance: null,
    published: input2.published ?? null,
    created: input2.created ?? null,
    downloads: null,
    previousVersion: input2.previousVersion ?? null,
    sources: code
  };
}

// src/engine/tar.ts
var MAX_UNPACKED = 300 * 1024 * 1024;
var BLOCK = 512;
async function gunzip(data) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
  const chunks = [];
  let total = 0;
  for (; ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_UNPACKED) {
      reader.cancel().catch(() => {
      });
      throw new Error("The package unpacks to more than 300 MB");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
var decoder2 = new TextDecoder();
var field = (b, from, len) => decoder2.decode(b.subarray(from, from + len)).replace(/\0[\s\S]*$/, "").trim();
function paxPath(data) {
  const m = decoder2.decode(data).match(/(?:^|\n)\d+ path=([^\n]+)\n/);
  return m ? m[1] : null;
}
async function readTgz(tgz) {
  if (tgz[0] !== 31 || tgz[1] !== 139) throw new Error("Not an npm package (.tgz)");
  const tar = await gunzip(tgz);
  const files = [];
  let longName = null;
  for (let p = 0; p + BLOCK <= tar.length; ) {
    const head = tar.subarray(p, p + BLOCK);
    if (head.every((x) => x === 0)) break;
    const size = parseInt(field(head, 124, 12), 8) || 0;
    const type = String.fromCharCode(head[156]);
    const data = tar.subarray(p + BLOCK, p + BLOCK + size);
    p += BLOCK + Math.ceil(size / BLOCK) * BLOCK;
    if (type === "x") {
      longName = paxPath(data) ?? longName;
      continue;
    }
    if (type === "L") {
      longName = decoder2.decode(data).replace(/\0[\s\S]*$/, "");
      continue;
    }
    if (type !== "0" && type !== "\0") {
      longName = null;
      continue;
    }
    const prefix = field(head, 345, 155);
    const full = longName ?? (prefix ? `${prefix}/` : "") + field(head, 0, 100);
    longName = null;
    files.push({ name: full.replace(/^\.?\/?[^/]+\//, ""), size, data });
  }
  if (!files.length) throw new Error("The package is empty");
  return files;
}

// src/engine/vscode.ts
var VSCODE_RULES = [
  ...CODE_RULES,
  {
    id: "vm",
    risk: "medium",
    title: "Runs code in a separate sandbox",
    why: "The vm module executes text as code. Together with a download, that code can be anything.",
    re: /require\(\s*["'](?:node:)?vm["']\s*\)|from\s*["'](?:node:)?vm["']/
  },
  {
    id: "hidden-shell",
    risk: "critical",
    title: "Downloads and runs something through PowerShell",
    why: "Hidden or encoded PowerShell that fetches a file is how most malicious extensions install their payload.",
    re: /powershell[^\n]{0,160}(?:-w(?:indowstyle)?["',\s]+hidden|-e(?:nc|ncodedcommand)["',\s]+[A-Za-z0-9+/=]{20}|\biex\b|\birm\b|\biwr\b|Invoke-(?:WebRequest|Expression|RestMethod)|DownloadString|DownloadFile)/i
  }
];
var CODE = /\.(?:[cm]?js|sh|ps1|bat|cmd)$/i;
var KNOWN_INSTALLS = 5e4;
var decoder3 = new TextDecoder();
var squash2 = (s) => s.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
function imitatedExtension(id, displayName, installs) {
  if (installs == null || installs >= KNOWN_INSTALLS || POPULAR_VSCODE[id]) return null;
  const [publisher, name] = id.toLowerCase().split(".");
  const title = squash2(displayName);
  for (const [other, otherTitle] of Object.entries(POPULAR_VSCODE)) {
    const [p, n] = other.toLowerCase().split(".");
    if (p === publisher) continue;
    if (title.length >= 5 && title === squash2(otherTitle) || n.length >= 6 && n === name) return other;
  }
  return null;
}
function analyzeVscode(input2) {
  const now = input2.now ?? Date.now();
  const files = input2.files.filter((f) => f.name.startsWith("extension/")).map((f) => ({ ...f, name: f.name.slice("extension/".length) }));
  let manifest = {};
  const pj = files.find((f) => f.name === "package.json");
  if (pj) {
    try {
      manifest = JSON.parse(decoder3.decode(pj.data));
    } catch {
    }
  }
  const own = files.filter((f) => !f.name.startsWith("node_modules/"));
  const { code, skipped } = readCode(own, CODE);
  const scan = scanCode(code, VSCODE_RULES, /* @__PURE__ */ new Set(), stripComments);
  const { hits, obfuscated } = scan;
  const reasons = [];
  let score = 0;
  const add = (points, risk, text) => {
    score += points;
    reasons.push({ risk, text });
  };
  const at = (id) => hits.find((h) => h.rule.id === id);
  const size = [...code.values()].reduce((n, t) => n + t.length, 0);
  const small = size < 6e4;
  const events = manifest.activationEvents ?? [];
  const eager = events.some((e) => e === "*" || e === "onStartupFinished");
  const main2 = manifest.main ?? manifest.browser ?? null;
  const flat = [
    ["hidden-shell", small ? 75 : 15, small ? "critical" : "medium", "Downloads or runs something through hidden PowerShell"],
    ["reverse-shell", 75, "critical", "Can open a remote shell to somebody else"],
    ["invisible", 75, "critical", "Hides data in invisible characters"],
    ["wipe", 60, "critical", "Contains a command that deletes your home folder"],
    ["decode-run", 60, "critical", "Runs code it has just decoded"],
    ["catcher", 50, "high", "Reports to a request-catcher site"],
    ["offscreen", 45, "high", "Pushes code off the screen with hundreds of spaces"],
    ["hidden-names", 45, "high", "Hides the names of what it uses"]
  ];
  for (const [id, points, risk, text] of flat) if (at(id)) add(points, risk, `${text} (${at(id).file})`);
  if (obfuscated.length) add(50, "high", `Contains scrambled, unreadable code (${list(obfuscated.map((o) => o.file), 2)})`);
  if (at("pipe-shell")) add(small ? 60 : 20, small ? "critical" : "medium", `Downloads a script and runs it (${at("pipe-shell").file})`);
  if (at("exfil")) add(small ? 45 : 15, small ? "high" : "medium", `Mentions a chat webhook, bot or tunnel address (${at("exfil").file})`);
  if (small) {
    if (at("ip-url") && at("exec")) add(50, "high", `Contacts a bare IP address and starts other programs (${at("ip-url").file})`);
    else if (at("network") && at("exec") && eager) add(35, "high", "A very small extension that goes online and starts other programs as soon as the editor opens");
    if ((at("vm") || at("eval")) && at("network")) add(45, "high", `Goes online and runs code built from text (${(at("vm") ?? at("eval")).file})`);
    if (at("secrets") && at("network")) add(50, "high", `Looks for saved credentials and goes online (${at("secrets").file})`);
    if (at("env-dump") && at("network")) add(45, "high", `Collects all environment variables and goes online (${at("env-dump").file})`);
    else if (at("recon") && at("network")) add(30, "medium", `Identifies your computer and goes online (${at("recon").file})`);
  }
  const looksOnly = !!(manifest.contributes?.themes ?? manifest.contributes?.iconThemes) && !manifest.contributes?.commands;
  if (looksOnly && main2 && (at("exec") || at("network"))) add(40, "high", `Presents itself as a theme but its code ${at("exec") ? "starts other programs" : "goes online"}`);
  const imitates = imitatedExtension(input2.name, input2.displayName ?? manifest.displayName ?? "", input2.installs ?? null);
  if (imitates) add(45, "high", `Has the same name as the popular extension "${imitates}", from a different publisher`);
  const packageAge = days(input2.created, now);
  const versionAge = days(input2.published, now);
  if (packageAge != null && packageAge < 30) add(15, "medium", `The extension first appeared ${age(packageAge)}`);
  else if (versionAge != null && versionAge < 3) add(5, "low", `This version was published ${age(versionAge)} \u2014 bad releases are usually caught within a few days`);
  if (input2.installs != null && input2.installs < 100) add(5, "low", `Only ${input2.installs} installs`);
  const when = !main2 ? [] : [{
    name: eager ? "as soon as the editor opens" : events.length ? events.slice(0, 4).join(", ") + (events.length > 4 ? "\u2026" : "") : "when one of its features is used",
    command: main2,
    files: []
  }];
  return {
    ecosystem: "vscode",
    name: input2.name,
    version: input2.version,
    description: input2.description ?? "",
    ...conclude(score, reasons),
    ...scan,
    installScripts: when,
    binaries: files.filter((f) => BINARY_FILE.test(f.name)).map((f) => f.name),
    imitates,
    advisories: [],
    skipped,
    dependencies: [...manifest.extensionDependencies ?? [], ...manifest.extensionPack ?? []],
    files: own.map((f) => ({ name: f.name, size: f.size })),
    publisher: input2.publisher ?? input2.name.split(".")[0],
    provenance: input2.verified ?? null,
    published: input2.published ?? null,
    created: input2.created ?? null,
    downloads: input2.installs ?? null,
    previousVersion: input2.previousVersion ?? null,
    sources: code
  };
}

// src/engine/sources.ts
var MAX_NEW_DEPENDENCIES = 5;
var MAX_UNPACKED2 = 300 * 1024 * 1024;
async function download(url, allowed) {
  const u = new URL(url);
  if (u.protocol !== "https:" || !allowed.test(u.hostname)) throw new Error("The download is hosted somewhere unexpected");
  const res = await fetch(u);
  if (!res.ok) throw new Error(`Couldn't download the package (${res.status})`);
  if (Number(res.headers.get("content-length") ?? 0) > MAX_ARCHIVE) throw new Error("The package is larger than 60 MB");
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > MAX_ARCHIVE) throw new Error("The package is larger than 60 MB");
  return buf;
}
async function unzip(buf) {
  const entries = readZip(buf);
  if (entries.reduce((n, e) => n + e.size, 0) > MAX_UNPACKED2) throw new Error("The package unpacks to more than 300 MB");
  const out = [];
  for (const e of entries) out.push({ name: e.name, size: e.size, data: /\.(?:[cm]?[jt]sx?|json|pyw?|pth|sh|ps1|bat|cmd)$|METADATA$|PKG-INFO$/i.test(e.name) && e.size < 8 * 1024 * 1024 ? await e.read() : new Uint8Array(0) });
  return out;
}
async function loadNpm(name, wanted) {
  const doc = await fetchDoc(name);
  return {
    ecosystem: "npm",
    name: doc.name,
    version: resolveVersion(doc, wanted),
    versions: Object.keys(doc.versions).sort((a, b) => compareVersions(b, a)),
    previousOf: (v) => previousVersion(doc, v),
    analyze: async (version, { lookups = true } = {}) => {
      const manifest = doc.versions[version];
      const before = previousVersion(doc, version);
      const previous = before ? doc.versions[before] : null;
      const [tgz, downloads, advisories, newDependencies] = await Promise.all([
        fetchTarball(manifest),
        fetchDownloads(doc.name),
        lookups ? fetchAdvisories(doc.name, version) : [],
        Promise.all(addedDependencies(manifest, previous).slice(0, MAX_NEW_DEPENDENCIES).map(async (n) => ({ name: n, created: await fetchCreated(n) })))
      ]);
      return analyzePackage({ manifest, previous, downloads, advisories, newDependencies, files: await readTgz(tgz), published: doc.time?.[version], created: doc.time?.created });
    }
  };
}
async function loadPyPI(name, wanted) {
  const res = await fetch(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  if (res.status === 404) throw new Error(`There is no package called "${name}" on PyPI`);
  if (!res.ok) throw new Error(`PyPI answered ${res.status}`);
  const doc = await res.json();
  const uploaded = (v) => doc.releases[v]?.map((f) => f.upload_time_iso_8601).sort()[0] ?? null;
  const versions = Object.keys(doc.releases).filter((v) => doc.releases[v].length).sort((a, b) => uploaded(b).localeCompare(uploaded(a)));
  if (!versions.length) throw new Error(`"${name}" has no files on PyPI`);
  const version = wanted ?? (doc.releases[doc.info.version]?.length ? doc.info.version : versions[0]);
  if (!doc.releases[version]?.length) throw new Error(`${doc.info.name} has no version "${wanted}"`);
  const previousOf = (v) => versions[versions.indexOf(v) + 1] ?? null;
  return {
    ecosystem: "pypi",
    name: doc.info.name,
    version,
    versions,
    previousOf,
    analyze: async (v, { lookups = true } = {}) => {
      const files = doc.releases[v];
      const usable = (f) => /\.(?:tar\.gz|tgz|zip|whl)$/i.test(f.filename);
      const pick = files.find((f) => f.packagetype === "sdist" && usable(f)) ?? files.find((f) => f.packagetype === "bdist_wheel");
      if (!pick) throw new Error("This version has no source archive or wheel to read");
      const [buf, advisories] = await Promise.all([download(pick.url, /^files\.pythonhosted\.org$/), lookups ? fetchAdvisories(normalizePyPI(doc.info.name), v, "PyPI") : []]);
      const isWheel = /\.whl$/i.test(pick.filename);
      const unpacked = /\.(?:whl|zip)$/i.test(pick.filename) ? await unzip(buf) : await readTgz(buf);
      const content = isWheel || !/\.zip$/i.test(pick.filename) ? unpacked : unpacked.map((f) => ({ ...f, name: f.name.replace(/^[^/]+\//, "") }));
      return analyzePython({
        name: doc.info.name,
        version: v,
        description: doc.info.summary,
        files: content,
        isWheel,
        advisories,
        dependencies: v === doc.info.version ? [...new Set((doc.info.requires_dist ?? []).filter((d) => !/;.*\bextra\b/.test(d)).map((d) => d.match(/^[\w.-]+/)?.[0] ?? d))] : [],
        publisher: doc.info.author || doc.info.maintainer || null,
        published: uploaded(v),
        created: uploaded(versions[versions.length - 1]),
        previousVersion: previousOf(v),
        yanked: files.every((f) => f.yanked) ? files[0].yanked_reason || true : null
      });
    }
  };
}
var VS_FLAGS = 1 | 128 | 256;
async function loadVscode(name, wanted) {
  const res = await fetch("https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json;api-version=7.2-preview.1" },
    body: JSON.stringify({ filters: [{ criteria: [{ filterType: 7, value: name }] }], flags: VS_FLAGS })
  });
  if (!res.ok) throw new Error(`The VS Code Marketplace answered ${res.status}`);
  const ext = (await res.json()).results?.[0]?.extensions?.[0];
  if (!ext) throw new Error(`There is no extension called "${name}" in the VS Code Marketplace. Use its full name: publisher.extension`);
  const byVersion = /* @__PURE__ */ new Map();
  for (const v of ext.versions) if (!byVersion.has(v.version) || !v.targetPlatform) byVersion.set(v.version, v);
  const versions = [...byVersion.keys()];
  const version = wanted ?? versions[0];
  if (!byVersion.has(version)) throw new Error(`${name} has no version "${wanted}"`);
  const { publisherName, displayName, isDomainVerified } = ext.publisher;
  const id = `${publisherName}.${ext.extensionName}`;
  const previousOf = (v) => versions[versions.indexOf(v) + 1] ?? null;
  return {
    ecosystem: "vscode",
    name: id,
    version,
    versions,
    previousOf,
    analyze: async (v) => {
      const entry = byVersion.get(v);
      const url = `https://marketplace.visualstudio.com/_apis/public/gallery/publishers/${publisherName}/vsextensions/${ext.extensionName}/${v}/vspackage${entry.targetPlatform ? `?targetPlatform=${entry.targetPlatform}` : ""}`;
      const buf = await download(url, /^marketplace\.visualstudio\.com$/);
      return analyzeVscode({
        name: id,
        version: v,
        displayName: ext.displayName,
        description: ext.shortDescription,
        files: await unzip(buf),
        publisher: displayName ?? publisherName,
        verified: !!isDomainVerified,
        installs: ext.statistics?.find((s) => s.statisticName === "install")?.value ?? null,
        published: entry.lastUpdated,
        created: ext.publishedDate,
        previousVersion: previousOf(v)
      });
    }
  };
}
function loadPackage(t) {
  return t.ecosystem === "npm" ? loadNpm(t.name, t.version) : t.ecosystem === "pypi" ? loadPyPI(t.name, t.version) : loadVscode(t.name, t.version);
}

// src/index.ts
var LOCKFILES = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"];
var WORKERS = 4;
var LIMIT = { dangerous: 70, careful: 35, never: Infinity };
var input = (name, fallback) => process.env[`INPUT_${name.toUpperCase()}`]?.trim() || fallback;
var command = (s) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
var cell = (s) => s.replace(/[\r\n]+/g, " ").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/([\\|`*_[\]])/g, "\\$1");
var count = (n) => `${n} package${n === 1 ? "" : "s"}`;
var say = (line) => {
  process.stdout.write(`${command(line)}
`);
};
var annotate = (level, file, text) => {
  process.stdout.write(`::${level} file=${command(file).replace(/[:,]/g, (c) => c === ":" ? "%3A" : "%2C")}::${command(text)}
`);
};
async function lockfileBefore(file) {
  const { GITHUB_EVENT_PATH, GITHUB_REPOSITORY, GITHUB_API_URL = "https://api.github.com" } = process.env;
  if (!GITHUB_EVENT_PATH || !GITHUB_REPOSITORY || !import_node_fs.default.existsSync(GITHUB_EVENT_PATH)) return null;
  const event = JSON.parse(import_node_fs.default.readFileSync(GITHUB_EVENT_PATH, "utf8"));
  const ref = event.pull_request?.base?.sha ?? event.before;
  if (!ref || /^0+$/.test(ref)) return null;
  const token = input("token", "");
  const res = await fetch(`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/contents/${file.split("/").map(encodeURIComponent).join("/")}?ref=${ref}`, {
    headers: { Accept: "application/vnd.github.raw+json", "User-Agent": "infoseckit-package-check", ...token ? { Authorization: `Bearer ${token}` } : {} }
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub answered ${res.status} for the previous lockfile`);
  return res.text();
}
async function readPackages(list2) {
  const queue = [...list2], reports = [], unread = [];
  await Promise.all(Array.from({ length: WORKERS }, async () => {
    for (let p = queue.shift(); p; p = queue.shift()) {
      try {
        const pkg = await loadPackage({ ecosystem: "npm", name: p.name, version: p.version });
        reports.push(await pkg.analyze(pkg.version, { lookups: false }));
      } catch (e) {
        unread.push(`${p.name}@${p.version}: ${e instanceof Error ? e.message : "couldn't be read"}`);
      }
    }
  }));
  return { reports: reports.sort((a, b) => b.score - a.score), unread };
}
async function main() {
  const root = process.env.GITHUB_WORKSPACE ?? process.cwd();
  const file = input("lockfile", LOCKFILES.find((f) => import_node_fs.default.existsSync(import_node_path.default.join(root, f))) ?? "");
  if (!file) throw new Error(`No lockfile found. Expected ${LOCKFILES.join(", ")}, or set the "lockfile" input`);
  const failOn = input("fail-on", "dangerous").toLowerCase();
  if (!(failOn in LIMIT)) throw new Error('"fail-on" must be dangerous, careful or never');
  const max = Number(input("max-packages", "40"));
  if (!Number.isInteger(max) || max < 0) throw new Error('"max-packages" must be a whole number');
  const lock = parseLockfile(import_node_fs.default.readFileSync(import_node_path.default.join(root, file), "utf8"));
  const audit = await auditProject(lock, say);
  let changed = [];
  let note = "Nothing to compare with, so only known problems and names were checked.";
  try {
    const before = await lockfileBefore(file);
    if (before) {
      const had = new Set(parseLockfile(before).packages.map((p) => `${p.name}@${p.version}`));
      changed = lock.packages.filter((p) => p.version && !p.outside && !had.has(`${p.name}@${p.version}`));
      note = `${count(changed.length)} added or updated.`;
    }
  } catch (e) {
    note = `The previous lockfile couldn't be read (${e instanceof Error ? e.message : "unknown error"}), so only known problems and names were checked.`;
  }
  const ordered = [...changed].sort((a, b) => Number(b.direct) - Number(a.direct) || Number(!!b.installScript) - Number(!!a.installScript));
  const { reports, unread } = await readPackages(ordered.slice(0, max));
  if (changed.length) note += ` ${reports.length} of ${changed.length} read.`;
  if (changed.length > max) note += ` The limit is ${max} (max-packages).`;
  const malware = audit.issues.filter((i) => i.kind === "malware");
  const listed = new Set(malware.map((i) => `${i.pkg.name}@${i.pkg.version}`));
  const flagged = reports.filter((r) => r.score >= 35 && !listed.has(`${r.name}@${r.version}`));
  const shown = new Set(flagged.map((r) => `${r.name}@${r.version}`));
  const others = audit.issues.filter((i) => i.kind === "outside" || i.kind === "lookalike" && !shown.has(`${i.pkg.name}@${i.pkg.version}`));
  const vulnerable = audit.issues.filter((i) => i.kind === "vulnerable");
  for (const i of malware) annotate("error", file, `${i.pkg.name}@${i.pkg.version}: ${i.text}`);
  for (const r of flagged) annotate(r.score >= LIMIT[failOn] ? "error" : "warning", file, `${r.name}@${r.version} \u2014 ${r.verdict}: ${r.reasons[0].text}`);
  for (const i of others) annotate("warning", file, `${i.pkg.name}: ${i.text}`);
  if (audit.osvFailed) annotate("warning", file, "The list of known problems couldn't be fully checked");
  const rows = [
    ...malware.map((i) => [`${i.pkg.name}@${i.pkg.version}`, "Known malware", i.text]),
    ...flagged.map((r) => [`${r.name}@${r.version}`, r.verdict, r.reasons.slice(0, 3).map((x) => x.text).join("; ")]),
    ...others.map((i) => [`${i.pkg.name}@${i.pkg.version}`, "Check it", i.text])
  ];
  const summary = [
    "## Package check",
    "",
    `${count(audit.total)} in \`${file}\`. ${note}`,
    "",
    ...rows.length ? ["| Package | Result | Why |", "|---|---|---|", ...rows.map((r) => `| ${r.map(cell).join(" | ")} |`)] : ["No suspicious packages found."],
    "",
    ...vulnerable.length ? [`${count(vulnerable.length)} with known vulnerabilities.`, ""] : [],
    ...unread.length ? ["Not read:", "", ...unread.map((u) => `- ${cell(u)}`), ""] : [],
    "Checked with [InfoSecKit Package Analyzer](https://www.infoseckit.com/package). A clean result means nothing suspicious was found, not a guarantee.",
    ""
  ].join("\n");
  if (process.env.GITHUB_STEP_SUMMARY) import_node_fs.default.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
  else process.stdout.write(summary);
  const bad = malware.length + flagged.filter((r) => r.score >= LIMIT[failOn]).length;
  if (process.env.GITHUB_OUTPUT) import_node_fs.default.appendFileSync(process.env.GITHUB_OUTPUT, `flagged=${malware.length + flagged.length}
`);
  say(`${count(audit.total)} checked, ${reports.length} read, ${malware.length + flagged.length} flagged`);
  if (bad && failOn !== "never") process.exitCode = 1;
}
main().catch((e) => {
  process.stdout.write(`::error::${command(e instanceof Error ? e.message : "The package check failed")}
`);
  process.exitCode = 1;
});
