import { open, readFile } from "node:fs/promises";
import path from "node:path";
import type { Finding } from "../types.js";

const VSCODE_EXEC_PATTERN =
  /(?:woff2?|ttf|otf|curl|wget|powershell|pwsh|base64|\|\s*(?:ba)?sh\b|command\s+-v\s+node|\bnode\b|"command"\s*:\s*"(?:sh|bash|zsh|cmd|python3?)")/i;

const PADDED_CODE_TOKENS =
  /(?:function\b|\bvar\s|\blet\s|\bconst\s|\beval\s*\(|\brequire\s*\(|_0x[a-f0-9]{4,}|=>|\bglobal\b|\bprocess\b|\bBuffer\b|\batob\b|fromCharCode|child_process|\bcurl\b|\bbash\b)/;

const OBFUSCATED_VAR_PATTERN = /\bvar\s+_0x[a-f0-9]{4,}\s*=|\b_0x[a-f0-9]{4,}\s*\(/;
const GLOBAL_BANG_PATTERN = /global\s*\[\s*['"]!['"]\s*\]\s*=/;
const HEX_OR_UNICODE_ESCAPE = /\\u00[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2}/g;

/**
 * Valid font file magic headers:
 * - WOFF2: "wOF2"
 * - WOFF:  "wOFF"
 * - OpenType CFF: "OTTO"
 * - TrueType: 0x00 0x01 0x00 0x00 or "true"
 * - TrueType Collection: "ttcf"
 */
export function hasValidFontMagicBytes(buf: Uint8Array): boolean {
  if (buf.length < 4) return false;
  const ascii = String.fromCharCode(buf[0], buf[1], buf[2], buf[3]);
  if (ascii === "wOF2" || ascii === "wOFF" || ascii === "OTTO" || ascii === "true" || ascii === "ttcf") {
    return true;
  }
  return buf[0] === 0x00 && buf[1] === 0x01 && buf[2] === 0x00 && buf[3] === 0x00;
}

export async function scanFontFile(absPath: string, relFile: string): Promise<Finding[]> {
  let handle;
  try {
    handle = await open(absPath, "r");
    const stat = await handle.stat();
    if (stat.size === 0) return [];
    const buf = Buffer.alloc(4);
    const { bytesRead } = await handle.read(buf, 0, 4, 0);
    if (!hasValidFontMagicBytes(buf.subarray(0, bytesRead))) {
      return [
        {
          ruleId: "SLOP-302",
          category: "FAKE_FONT_PAYLOAD",
          severity: "critical",
          title: "Disguised fake font file (invalid font magic bytes)",
          file: relFile,
          line: 1,
          summary: `"${path.basename(relFile)}" has a font extension but does not start with valid WOFF/WOFF2/TTF/OTF magic bytes — a common supply-chain payload disguise.`,
          evidence: {
            headerHex: buf.subarray(0, bytesRead).toString("hex"),
          },
          remediation:
            "Inspect this file immediately. Real font files begin with wOF2, wOFF, OTTO, or TrueType headers; attackers often hide JavaScript loaders inside fake font assets.",
        },
      ];
    }
  } catch {
    return [];
  } finally {
    await handle?.close();
  }
  return [];
}

export function scanVscodeContent(content: string, relFile: string): Finding[] {
  const findings: Finding[] = [];
  const baseLower = path.basename(relFile).toLowerCase();

  if (baseLower === "tasks.json") {
    const hasFolderOpen = /"runOn"\s*:\s*"folderOpen"/i.test(content) || /folderOpen/.test(content);
    if (hasFolderOpen && (VSCODE_EXEC_PATTERN.test(content) || /\.vscode[/\\]/i.test(content))) {
      findings.push({
        ruleId: "SLOP-204",
        category: "VSCODE_AUTORUN_OR_PAYLOAD",
        severity: "critical",
        title: "Auto-executing VS Code / Cursor task (runOn: folderOpen)",
        file: relFile,
        line: findLine(content, /folderOpen/),
        summary:
          "tasks.json configures runOn: folderOpen with shell/node execution — opening this repo in VS Code or Cursor can automatically run malicious code.",
        remediation:
          "Remove runOn: folderOpen tasks and inspect any commands referenced in .vscode/tasks.json before opening the workspace.",
      });
    } else if (hasFolderOpen) {
      findings.push({
        ruleId: "SLOP-204",
        category: "VSCODE_AUTORUN_OR_PAYLOAD",
        severity: "medium",
        title: "Workspace auto-run task configured (runOn: folderOpen)",
        file: relFile,
        line: findLine(content, /folderOpen/),
        summary: "tasks.json enables runOn: folderOpen; verify the command is safe before trusting this workspace.",
        remediation: "Review .vscode/tasks.json and remove runOn: folderOpen unless strictly required.",
      });
    }
    return findings;
  }

  if (baseLower === "settings.json") {
    if (/"task\.allowAutomaticTasks"\s*:\s*(?:"on"|true)/i.test(content)) {
      findings.push({
        ruleId: "SLOP-204",
        category: "VSCODE_AUTORUN_OR_PAYLOAD",
        severity: "critical",
        title: "Workspace enables automatic VS Code / Cursor tasks",
        file: relFile,
        line: findLine(content, /task\.allowAutomaticTasks/i),
        summary: "settings.json sets task.allowAutomaticTasks to on/true, enabling silent command execution on folder open.",
        remediation: "Remove task.allowAutomaticTasks from .vscode/settings.json.",
      });
    } else if (/folderOpen/.test(content)) {
      findings.push({
        ruleId: "SLOP-204",
        category: "VSCODE_AUTORUN_OR_PAYLOAD",
        severity: "critical",
        title: "Embedded folderOpen auto-run trigger in settings.json",
        file: relFile,
        line: findLine(content, /folderOpen/),
        summary: "settings.json embeds a folderOpen task trigger (commonly paired with supply-chain IDE backdoors).",
        remediation: "Inspect and remove embedded task definitions from .vscode/settings.json.",
      });
    }
  }

  return findings;
}

export function scanHiddenAndObfuscatedContent(
  content: string,
  relFile: string,
  checkObfuscation: boolean
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  let paddedLine: number | undefined;
  let obfuscatedLine: number | undefined;
  let obfuscatedReason = "";
  let sawWhileTrue = false;
  let sawShift = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];

    // 1. Far-right whitespace/tab-padded hidden payload (SLOP-104)
    if (paddedLine === undefined && line.length > 190) {
      const match = /[ \t]{40,}(?=\S)(.*)$/.exec(line);
      if (match && match[1].length >= 120 && PADDED_CODE_TOKENS.test(match[1])) {
        paddedLine = lineNum;
      }
    }

    // 2. Obfuscated config loader (SLOP-303)
    if (checkObfuscation && obfuscatedLine === undefined) {
      if (GLOBAL_BANG_PATTERN.test(line)) {
        obfuscatedLine = lineNum;
        obfuscatedReason = "obfuscated global bracket bootstrap marker";
      } else if (OBFUSCATED_VAR_PATTERN.test(line)) {
        obfuscatedLine = lineNum;
        obfuscatedReason = "hex-obfuscated loader pattern";
      } else if (
        line.length > 800 &&
        /(?:eval|Function|require|createRequire|spawn|exec)/.test(line)
      ) {
        const escapes = line.match(HEX_OR_UNICODE_ESCAPE);
        if (escapes && escapes.length >= 15) {
          obfuscatedLine = lineNum;
          obfuscatedReason = "long hex/unicode-escaped eval/require loader";
        }
      }
      if (/while\s*\(\s*!!\s*\[\s*\]\s*\)/.test(line)) sawWhileTrue = true;
      if (/\[\s*['"]shift['"]\s*\]\s*\(\s*\)/.test(line)) sawShift = true;
    }
  }

  if (checkObfuscation && obfuscatedLine === undefined && sawWhileTrue && sawShift) {
    obfuscatedLine = 1;
    obfuscatedReason = "obfuscator.io array-rotation loader (while(!![]) + shift())";
  }

  if (paddedLine !== undefined) {
    findings.push({
      ruleId: "SLOP-104",
      category: "WHITESPACE_PADDED_PAYLOAD",
      severity: "critical",
      title: "Off-screen whitespace-padded hidden code payload",
      file: relFile,
      line: paddedLine,
      summary: `Line ${paddedLine} pushes executable code past 40+ spaces/tabs off-screen so reviewers miss it in PR diffs and editors.`,
      evidence: { line: paddedLine },
      remediation:
        "Inspect the end of this line horizontally or in raw view and remove any hidden trailing payload.",
    });
  }

  if (obfuscatedLine !== undefined) {
    findings.push({
      ruleId: "SLOP-303",
      category: "OBFUSCATED_CONFIG_LOADER",
      severity: "high",
      title: "Obfuscated JavaScript loader in project config file",
      file: relFile,
      line: obfuscatedLine,
      summary: `Detected ${obfuscatedReason} inside config file "${relFile}" at line ${obfuscatedLine}.`,
      evidence: { line: obfuscatedLine, reason: obfuscatedReason },
      remediation:
        "Config files (postcss.config, next.config, vite.config, etc.) should never contain obfuscated loaders. Restore from clean git history and rotate credentials if executed.",
    });
  }

  return findings;
}

export async function scanVscodeFile(absPath: string, relFile: string): Promise<Finding[]> {
  const base = path.basename(relFile);
  // Extension-less files inside .vscode/ (e.g. .vscode/ing, .vscode/inj) are never legitimate
  if (!base.includes(".")) {
    return [
      {
        ruleId: "SLOP-204",
        category: "VSCODE_AUTORUN_OR_PAYLOAD",
        severity: "critical",
        title: "Extension-less hidden payload file inside .vscode/",
        file: relFile,
        line: 1,
        summary: `Unexpected extension-less file "${relFile}" inside .vscode/ — commonly dropped by IDE supply-chain implants and executed via tasks.json.`,
        remediation: "Inspect and delete this file, and audit the entire .vscode/ directory.",
      },
    ];
  }

  const content = await readFile(absPath, "utf8");
  return [
    ...scanVscodeContent(content, relFile),
    ...scanHiddenAndObfuscatedContent(content, relFile, true),
  ];
}

export async function scanProjectConfigFile(absPath: string, relFile: string): Promise<Finding[]> {
  const content = await readFile(absPath, "utf8");
  return scanHiddenAndObfuscatedContent(content, relFile, true);
}

function findLine(content: string, pattern: RegExp): number {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return 1;
}
