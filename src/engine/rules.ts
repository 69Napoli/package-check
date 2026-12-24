import type { Risk } from "./risk";

// What to look for in the code of an npm package. Most of these are ordinary
// on their own — every HTTP client opens connections — so the score comes from
// combinations and from whether the code runs by itself at install time
// (see analyze.ts), not from a single hit.

export interface CodeRule { id: string; risk: Risk; title: string; why: string; re: RegExp }

export const CODE_RULES: CodeRule[] = [
  { id: "secrets", risk: "high", title: "Looks for saved credentials", why: "Refers to files that hold keys and passwords: SSH keys, .npmrc tokens, cloud credentials, browser logins or wallets.",
    re: /["'`/\\]\.(?:npmrc|git-credentials|netrc|pypirc)\b|["'`/\\]\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws[/\\"'`, ]+credentials|\.docker[/\\]config\.json|\.kube[/\\]config|Login Data["'`]|logins\.json|wallet\.dat|\.config[/\\]solana|trufflehog/ },
  { id: "tokens", risk: "medium", title: "Reads access tokens", why: "Names publishing or cloud tokens such as NPM_TOKEN, GITHUB_TOKEN or AWS_SECRET_ACCESS_KEY.",
    re: /\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|DISCORD_TOKEN)\b/ },
  { id: "env-dump", risk: "medium", title: "Collects all environment variables", why: "Environment variables often hold passwords and tokens. Taking all of them at once is rarely needed.",
    re: /JSON\.stringify\(\s*process\.env\s*[,)]|Object\.(?:entries|values)\(\s*process\.env\s*\)/ },
  { id: "recon", risk: "low", title: "Identifies the computer", why: "Reads the computer name, user name or network addresses.",
    re: /\.hostname\(\)|\.userInfo\(\)|\.networkInterfaces\(\)|\bwhoami\b/ },
  { id: "network", risk: "low", title: "Connects to the internet", why: "Normal for many packages; it matters when it happens during install or next to credentials.",
    re: /(?:require\(\s*|from\s*|import\(\s*)["'](?:node:)?(?:https?|net|tls|dgram|dns|axios|node-fetch|request|got|undici|ws)["']|\bfetch\s*\(\s*["'`\w]|new\s+XMLHttpRequest/ },
  { id: "exec", risk: "medium", title: "Runs other programs", why: "Uses child_process to start commands on your computer.",
    re: /["'](?:node:)?child_process["']/ },
  { id: "exfil", risk: "high", title: "Mentions a data drop-off point", why: "Chat webhooks, Telegram bots and temporary tunnels are where stolen data is often sent.",
    re: /discord(?:app)?\.com\/api\/webhooks\/\d|api\.telegram\.org\/bot|\.ngrok(?:-free)?\.(?:io|app)|\.trycloudflare\.com/ },
  { id: "catcher", risk: "high", title: "Reports to a request-catcher site", why: "These sites exist to record incoming requests. Attackers and testers use them to collect data from other people's computers.",
    re: /webhook\.site|\.pipedream\.net|\.oast\.(?:fun|pro|live|site|online|me)\b|\.burpcollaborator\.net|\.oastify\.com|requestbin\.|\.requestrepo\.com|\.dnslog\.|\.canarytokens\.com|\.beeceptor\.com|\.interact\.sh|bin\.graversen\.io/ },
  { id: "ip-url", risk: "medium", title: "Contacts a bare IP address", why: "Real services use a domain name; a raw public IP address is common in malware.",
    re: /\bhttps?:\/\/(?!127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1|8\.8\.|1\.2\.3\.4|255\.)(?:\d{1,3}\.){3}\d{1,3}\b/ },
  { id: "decode-run", risk: "critical", title: "Runs code it has just decoded", why: "Decoding hidden text and executing it straight away keeps the real code out of sight.",
    re: /\b(?:eval|Function)\s*\(\s*(?:\(?\s*)?(?:atob\s*\(|Buffer\.from\s*\(|unescape\s*\(|decodeURIComponent\s*\(\s*(?:atob|escape)|String\.fromCharCode\s*\(|require\(\s*["'](?:node:)?zlib)/ },
  { id: "eval", risk: "low", title: "Builds code from text", why: "eval and new Function are common in compilers and template engines, but can also hide behaviour.",
    re: /\beval\s*\(\s*[^)\s]|\bnew\s+Function\s*\(/ },
  { id: "invisible", risk: "critical", title: "Hides data in invisible characters", why: "Long runs of invisible Unicode characters have been used to smuggle code past reviewers.",
    re: /[\uFE00-\uFE0F]{16,}|(?:\uDB40[\uDC00-\uDDEF]){16,}/ },
  { id: "offscreen", risk: "high", title: "Pushes code off the screen", why: "Hundreds of spaces before a statement hide it from anyone scrolling through the file.",
    re: /[;})][ \t]{250,}[^\s/*]/ },
  { id: "spread", risk: "high", title: "Publishes packages or edits workflows", why: "Self-spreading npm worms publish themselves with stolen tokens and add GitHub workflow files.",
    re: /npm\s+publish\b|["'`]publish["'`]\s*,\s*["'`]--|\/user\/repos\?|registry\.npmjs\.org\/-\/(?:whoami|npm\/v1\/tokens)/ },
  { id: "persist", risk: "high", title: "Sets itself to start again later", why: "Writes to places that run programs at login: crontab, LaunchAgents, the Startup folder or shell profiles.",
    re: /\bcrontab\s+-|LaunchAgents|Start Menu[/\\]+Programs[/\\]+Startup|schtasks\s+\/create|CurrentVersion[/\\]+Run\b|systemctl\s+(?:--user\s+)?enable/i },
  { id: "system-files", risk: "high", title: "Reads system account files", why: "/etc/passwd and /etc/shadow list the accounts on a computer. A package has no use for them.",
    re: /\/etc\/(?:passwd|shadow)\b/ },
  { id: "reverse-shell", risk: "critical", title: "Opens a remote shell", why: "Connects a command prompt on your computer to somebody else's.",
    re: /\/dev\/tcp\/(?!localhost|127\.)[\w$.{]+\/[\d$]|\bnc\s+(?:-\w+\s+)*-e\b|(?:net\.Socket|net\.connect|createConnection)[\s\S]{0,600}?spawn\(\s*["'`](?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?|powershell)|\bmkfifo\s+\/tmp|\bbash\s+-i\s*[&|>\d]|spawn\(\s*["'`](?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?)["'`][\s\S]{0,600}?\.pipe\(\s*\w+\.stdin/ },
  { id: "pipe-shell", risk: "high", title: "Runs a script straight from the internet", why: "Downloads a script and hands it to the command line without anyone seeing it.",
    re: /\b(?:exec|execSync|spawn|spawnSync)\(\s*["'`][^\n]{0,80}\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:ba|z)?sh\b/ },
  { id: "hidden-names", risk: "high", title: "Hides the names of what it uses", why: "Module names and commands are stored encoded, so a reader can't see what gets loaded.",
    re: /require\(\s*(?:Buffer\.from\(\s*["'][0-9a-fA-F+/=]+["']\s*,|atob\()/ },
  { id: "xor-text", risk: "low", title: "Unscrambles text as it runs", why: "Normal in encryption libraries; in an install script it usually hides addresses and commands.",
    re: /String\.fromCharCode\(\s*\w+(?:\[\w+\]|\.charCodeAt\(\w+\))\s*\^/ },
  { id: "detached", risk: "medium", title: "Leaves a program running in the background", why: "Starts a process that keeps going after the install has finished, with its output hidden.",
    re: /detached\s*:\s*(?:true|!0)/ },
  { id: "runtime", risk: "medium", title: "Installs another JavaScript runtime", why: "Recent npm worms download Bun and run their code in it, out of sight of tools that watch Node.",
    re: /bun\.sh\/install/ },
  { id: "wipe", risk: "critical", title: "Can delete your home folder", why: "Contains a command that removes the user's files.",
    re: /rm\s+-rf\s+(?:(?:~|\$HOME)\/?(?:\*|["'`;\s]|$)|\/\*|--no-preserve-root)|(?:rmSync|rmdirSync|rimraf(?:\.sync)?)\s*\(\s*(?:os\.)?homedir\(\)\s*[,)]/ },
];

/** Shell text that has no business in an install script, matched against the script line itself. */
export const SCRIPT_RULES: { re: RegExp; risk: Risk; text: string }[] = [
  { re: /\b(?:curl|wget)\b[^|;&]*(?:\|\s*(?:ba|z)?sh\b|-o\s|\s-O\b)|\b(?:iwr|irm|invoke-webrequest|downloadstring|bitsadmin|certutil)\b/i, risk: "critical", text: "downloads something and runs it" },
  { re: /\bnode\s+(?:-e|--eval|-p)\b.{80,}/i, risk: "high", text: "runs a block of code written straight into the script" },
  { re: /powershell|\bmshta\b|\bbase64\s+(?:-d|--decode)\b|\/dev\/tcp\//i, risk: "critical", text: "starts PowerShell or decodes hidden commands" },
  { re: /\bmkfifo\b|\bbash\s+-i\b|\bnc\s+(?:-\w+\s+)*[\w.-]+\s+\d+/, risk: "critical", text: "opens a remote shell to somebody else" },
  { re: /\/etc\/(?:passwd|shadow)\b/, risk: "critical", text: "reads the list of accounts on your computer" },
  { re: /\b(?:curl|wget)\b.*(?:\s(?:-d|-F|-T|--data\S*|--form\S*|--upload-file)\s|\s-X\s*POST)/i, risk: "critical", text: "sends data from your computer over the network" },
  { re: /\b(?:curl|wget)\s/i, risk: "high", text: "contacts a server directly from the command line" },
  { re: /\b(?:curl|wget|nslookup|ping)\b.*(?:\$\(|`|whoami|hostname|%USERNAME%)/i, risk: "critical", text: "sends details about your computer over the network" },
];
