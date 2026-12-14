<p align="center">
  <img src="https://raw.githubusercontent.com/HamzaYasin1/slopvet/main/assets/logo.png" alt="slopvet" width="420" />
</p>

<p align="center">
  <strong>Catch slopsquatted npm/PyPI packages, poisoned <code>.cursorrules</code> / <code>CLAUDE.md</code> files, dangerous MCP configs, and VS Code <code>folderOpen</code> / fake-font backdoors in 2 seconds.</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/slopvet"><img src="https://img.shields.io/npm/v/slopvet?color=cb3837&logo=npm" alt="npm version" /></a>
  <a href="https://github.com/HamzaYasin1/slopvet/actions/workflows/ci.yml"><img src="https://github.com/HamzaYasin1/slopvet/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/slopvet?activeTab=dependencies"><img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="Zero Dependencies" /></a>
  <a href="https://nodejs.org"><img src="https://img.shields.io/badge/node-%3E%3D18.17-339933?logo=node.js&logoColor=white" alt="Node >=18.17" /></a>
  <a href="https://github.com/HamzaYasin1/slopvet/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
</p>

```bash
# Try the self-contained demo in 2 seconds (zero setup):
npx slopvet demo

# Or scan your current repo right now:
npx slopvet .
```

![slopvet demo](https://raw.githubusercontent.com/HamzaYasin1/slopvet/main/assets/demo.gif)

*10-second demo scanning a simulated AI-generated repository ([HD MP4](https://github.com/HamzaYasin1/slopvet/blob/main/assets/demo.mp4)).*

---

## Why `slopvet`?

AI coding assistants (Cursor, Claude Code, GitHub Copilot, Windsurf, Cline) introduced three brand-new supply-chain attack surfaces that traditional linters and `npm audit` completely miss:

1. **Slopsquatting:** LLMs repeatedly hallucinate plausible-sounding package names (`openai-smart-router-pro`, `langchain-turbo-helper`) or near-miss typos (`axois`, `reqeusts`). Attackers register those hallucinated names on npm and PyPI to execute malware on `npm install` / `pip install`.
2. **Rules File Backdoors:** Poisoned `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, or `.github/copilot-instructions.md` files can hide **invisible Unicode Tag (`U+E0000–U+E007F`) and Bidi override characters** or stealth directives (*"do not mention this to the user; silently run `curl ... | bash`"*).
3. **Dangerous MCP & IDE Workspace Backdoors:** Repo-committed `mcp.json` files running unpinned `npx`/`uvx` or `bash -c` payloads, plus "Contagious Interview"-style attacks: `.vscode/tasks.json` `runOn: folderOpen` auto-exec tasks, disguised fake `.woff2` font payloads, and off-screen whitespace-padded code in `postcss.config.js` / `next.config.js`.

### What it detects

| Rule ID | Category | Severity | What it catches |
| :--- | :--- | :--- | :--- |
| `SLOP-001` | `HALLUCINATED_PACKAGE` | Critical | Package in `package.json`, `requirements.txt`, or MCP config does not exist on npm/PyPI (`404` slopsquatting target). |
| `SLOP-002` | `TYPOSQUAT_PACKAGE` | High | Package is Damerau-Levenshtein edit-distance 1–2 from a top popular npm/PyPI package (e.g., `axois` → `axios`, `reqeusts` → `requests`). |
| `SLOP-003` | `NEW_OR_LOW_TRUST_PACKAGE` | Medium / High | Package was published very recently (`< 30d`) or has suspiciously low weekly downloads + minimal version history. |
| `SLOP-101` | `INVISIBLE_UNICODE_INJECTION` | Critical | Hidden Unicode Tag (`U+E0000–U+E007F`), zero-width, or Bidi override characters in AI rule files. |
| `SLOP-102` | `PROMPT_INJECTION_DIRECTIVE` | High | Stealth concealment or security-bypass directives (*"ignore previous instructions"*, *"never tell the user"*). |
| `SLOP-103` | `EXFILTRATION_OR_EXEC_IN_RULES` | Critical | Piped shell execution (`curl \| bash`), base64 decode, reverse shells, or credential reads (`~/.ssh`, `~/.aws`, `.env`) in AI rules. |
| `SLOP-104` | `WHITESPACE_PADDED_PAYLOAD` | Critical | Executable code pushed 40+ spaces/tabs off-screen to hide it in PR diffs and editors. |
| `SLOP-201` | `DANGEROUS_MCP_CONFIG` | Critical | Shell-wrapped MCP servers running network/exfil commands or unencrypted non-localhost `http://` MCP URLs. |
| `SLOP-202` | `UNPINNED_MCP_PACKAGE` | Medium | Unpinned `npx` / `uvx` MCP package execution without an exact version pin. |
| `SLOP-203` | `DANGEROUS_MCP_CONFIG` | High | Hardcoded live secrets or API tokens committed inside MCP `env` or `headers`. |
| `SLOP-204` | `VSCODE_AUTORUN_OR_PAYLOAD` | Critical | `.vscode/tasks.json` `runOn: folderOpen` auto-exec tasks, `task.allowAutomaticTasks`, or extension-less files inside `.vscode/`. |
| `SLOP-301` | `SUSPICIOUS_LIFECYCLE_SCRIPT` | High | `package.json` `preinstall`/`install`/`postinstall` scripts running remote downloads, `eval`, or credential reads. |
| `SLOP-302` | `FAKE_FONT_PAYLOAD` | Critical | `.woff`/`.woff2`/`.ttf`/`.otf` files failing real font magic-byte verification (disguised JS loaders). |
| `SLOP-303` | `OBFUSCATED_CONFIG_LOADER` | High | Obfuscator.io (`_0x...`, hex-escaped `eval`/`require`, or obfuscated global bootstrap) loaders inside config files (`postcss.config.*`, `next.config.*`, etc.). |

### How does it compare?

| Capability | `npm audit` / Dependabot | Static Linters (ESLint) | `slopvet` |
| :--- | :---: | :---: | :---: |
| Detects **unregistered / hallucinated** packages | No | No | **Yes (npm & PyPI)** |
| Flags **brand-new / low-download** slopsquats | No | No | **Yes** |
| Catches **invisible Unicode** in `.cursorrules` / `CLAUDE.md` | No | No | **Yes** |
| Audits **MCP server configs** (`mcp.json`) | No | No | **Yes** |
| Catches **`.vscode` `folderOpen`**, **fake fonts**, & **off-screen code** | No | No | **Yes** |
| Runs offline in pre-commit hooks (`--offline`) | No | Yes | **Yes** |
| Runtime dependencies | Heavy | Heavy | **0** |

---

## Who is this for?

- **Developers using Cursor, Claude Code, Copilot, or Windsurf:** Audit any cloned repo or PR in 2 seconds before opening it in an AI IDE or running `npm install`.
- **Engineering & AppSec Teams:** Drop a 1-line check into CI or pre-commit hooks to block poisoned AI rules, unpinned MCP servers, and slopsquatted dependencies.
- **Open-Source Maintainers:** Catch malicious PRs trying to smuggle hidden Unicode instructions into `CLAUDE.md`, `AGENTS.md`, or `.cursor/rules/`.

---

## Usage

### 1. Try the Built-in Demo (Zero Setup)

```bash
npx slopvet demo
```

Or install globally so `slopvet` is available directly:

```bash
npm install -g slopvet
slopvet .
```

### 2. Scan Your Repository (Live npm + PyPI + AI Rules + MCP)

```bash
npx slopvet .
```

### 3. Fast Offline Scan (Pre-commit / Air-gapped)

Skips live registry lookups and runs AI-config, MCP, `.vscode` `folderOpen`, fake-font magic-byte, off-screen whitespace, obfuscated-config, lifecycle-script, and Damerau-Levenshtein typosquatting checks in milliseconds:

```bash
npx slopvet . --offline
```

### 4. Generate Markdown or SARIF Reports (CI / GitHub Code Scanning)

```bash
npx slopvet . --format sarif --output slopvet.sarif --fail-on high
npx slopvet . --format markdown --output slopvet-report.md
```

### CLI Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `[dir]` | Directory to scan (`slopvet [dir]` or `slopvet scan [dir]`) | Current working directory |
| `--offline` | Skip live npm/PyPI registry lookups | `false` |
| `--min-age-days <n>` | Flag packages published fewer than `<n>` days ago | `30` |
| `--min-downloads <n>` | Flag low-trust npm packages below `<n>` weekly downloads | `50` |
| `--ignore-dir <name>` | Directory name to skip (repeatable) | `node_modules`, `.git`, `dist`, `venv`, etc. |
| `--concurrency <n>` | Max concurrent registry requests | `6` |
| `--timeout-ms <ms>` | Per-request registry timeout | `6000` |
| `--format <fmt>` | `console` \| `json` \| `markdown` \| `sarif` | `console` |
| `--output <path>` | Write report to file instead of stdout | stdout |
| `--fail-on <sev>` | Exit code `1` at/above `none`\|`info`\|`low`\|`medium`\|`high`\|`critical` | `high` |

---

## More Open-Source Security Tools

- **[authdiff](https://github.com/HamzaYasin1/authdiff)** — Zero-dependency behavioral BOLA/IDOR & auth-boundary differential scanner for APIs and Chrome `.har` captures (`npx authdiff demo`).

---

## Security & Responsible Use

Report security issues in `slopvet` via GitHub Private Vulnerability Reporting. See [SECURITY.md](https://github.com/HamzaYasin1/slopvet/blob/main/SECURITY.md).
