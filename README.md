# InfoSecKit Package Check

A GitHub Action that checks the npm packages in your lockfile **before anyone installs them**.

- Looks for known malware and look-alike names (`axois` instead of `axios`) in the whole lockfile.
- Downloads and reads the code of every package a pull request adds or updates: install scripts, hidden code, credential theft, downloads that get executed.
- Never installs or runs a package. No account or API key needed.

## Use it

Create `.github/workflows/package-check.yml`:

```yaml
name: Package check
on: pull_request
permissions:
  contents: read
jobs:
  packages:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: 69Napoli/package-check@v1
```

If you add it to a job that also installs your dependencies, put it **before** the install step. Malicious packages usually do their damage while they are being installed.

The results appear as notes on the pull request and as a table on the run's summary page.

## Options

| Input | Default | Meaning |
|---|---|---|
| `lockfile` | found automatically | Path to `package-lock.json`, `pnpm-lock.yaml` or `yarn.lock` |
| `fail-on` | `dangerous` | When to fail the job: `dangerous`, `careful` (stricter) or `never` |
| `max-packages` | `40` | Most added or updated packages to read in one run |
| `token` | the job's own token | Used only to read the previous version of the lockfile |

The `flagged` output holds the number of flagged packages.

Known malware always fails the job, unless `fail-on` is `never`. Packages from outside the npm registry and known vulnerabilities are only reported. So are look-alike names, except with `fail-on: careful`, where a newly added one fails the job.

## How good is it?

We tested the rules on packages that were not used to write them:

| | Packages | Flagged |
|---|---|---|
| Malicious npm packages | 500 | 71.0% |
| Legitimate npm packages | 1,493 | 1 package |

"Flagged" means "Be careful" or "Dangerous". With the default `fail-on: dangerous`, 47.2% of the malicious packages would have failed the job and the others would have shown a warning. Set `fail-on: careful` to fail on both.

A clean result means nothing suspicious was found. It is not a guarantee. [How we measured it](https://www.infoseckit.com/blog/testing-package-scanner-malicious-npm-pypi-vscode).

## What leaves your repository

Package names and versions are sent to [OSV](https://osv.dev) and the npm registry. Your code isn't sent anywhere, and nothing is sent to us.

## Check one package by hand

The same engine runs in the browser at [infoseckit.com/package](https://www.infoseckit.com/package). It also reads PyPI packages and VS Code extensions. InfoSecKit was called YARA.X until December 2026.

## Development

```sh
pnpm install
pnpm test
pnpm typecheck
pnpm build
```

GitHub runs `dist/index.cjs` directly, so commit it after every change in `src/`. The rules are in `src/engine/rules.ts` and the scoring is in `src/engine/analyze.ts`.

Wrong result? Open an issue with the package name and version. Please don't attach malware.

## License

[MIT](LICENSE)
