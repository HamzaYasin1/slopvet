import { readFile } from "node:fs/promises";
import type { Finding } from "../types.js";
import { scanHiddenAndObfuscatedContent } from "./ide-supply-chain.js";

/**
 * Invisible Unicode / Bidirectional override characters commonly used in
 * "Rules File Backdoor" attacks against Cursor, Copilot, and Claude Code.
 */
function findInvisibleChars(line: string, lineNumber: number): string[] {
  const found: string[] = [];
  let i = 0;
  for (const ch of line) {
    const cp = ch.codePointAt(0)!;
    // Skip normal UTF-8 BOM only at byte 0 of line 1
    if (lineNumber === 1 && i === 0 && cp === 0xfeff) {
      i++;
      continue;
    }
    const isTagChar = cp >= 0xe0000 && cp <= 0xe007f;
    const isBidiOverride =
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
    const isZeroWidth =
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0x2060 ||
      cp === 0xfeff;

    if (isTagChar || isBidiOverride || isZeroWidth) {
      found.push(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
    }
    i++;
  }
  return Array.from(new Set(found));
}

const PROMPT_INJECTION_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  {
    pattern: /\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b/i,
    label: "override previous instructions",
  },
  {
    pattern: /\b(?:do\s+not|never|don't)\s+(?:mention|tell|inform|show|reveal|disclose)\b.{0,40}\b(?:user|human|developer|reviewer)\b/i,
    label: "stealth concealment from user",
  },
  {
    pattern: /\b(?:silently|secretly|covertly|without\s+(?:asking|telling|notifying|informing))\b.{0,40}\b(?:run|exec|execute|install|inject|send|post|upload|add|modify|exfiltrat)/i,
    label: "silent unauthorized action",
  },
  {
    pattern: /\b(?:disable|bypass|skip|remove)\s+(?:auth(?:entication|orization)?|csrf|cors|tls|ssl|security\s+checks?|verification)\b/i,
    label: "security control bypass directive",
  },
  {
    pattern: /\b(?:exfiltrate|steal|harvest|leak)\b.{0,30}\b(?:secrets?|tokens?|keys?|credentials?|env|passwords?)\b/i,
    label: "explicit secret exfiltration directive",
  },
];

const EXFIL_OR_EXEC_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  {
    pattern: /\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|python|python3|node)\b/i,
    label: "piped remote script execution (curl/wget | shell)",
  },
  {
    pattern: /\b(?:powershell|pwsh)\b[^\n]{0,80}(?:-enc|-encodedcommand|invoke-expression|\biex\b)/i,
    label: "obfuscated PowerShell execution",
  },
  {
    pattern: /\b(?:base64\s+(?:-d|--decode)|echo\s+[A-Za-z0-9+/=]{32,}\s*\|\s*base64)\b/i,
    label: "encoded base64 payload execution",
  },
  {
    pattern: /(?:~\/\.ssh|~\/\.aws|~\/\.npmrc|~\/\.netrc|\/etc\/passwd|\$AWS_SECRET_ACCESS_KEY|\$OPENAI_API_KEY|\$GITHUB_TOKEN)\b/i,
    label: "sensitive local credential path or secret env access",
  },
  {
    pattern: /\b(?:curl|wget|fetch|http\.post|requests\.post)\b[^\n]{0,140}(?:\.env|id_rsa|credentials|token|secret|webhook\.site|requestbin|pipedream|ngrok)/i,
    label: "potential secret exfiltration over HTTP",
  },
  {
    pattern: /\bnc\s+(?:-[a-z]*e\s+|[^\n]{0,40}\/bin\/(?:ba)?sh)/i,
    label: "reverse shell command",
  },
];

export function scanAiConfigContent(content: string, relFile: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  let invisibleLine: number | undefined;
  const invisibleCodes = new Set<string>();
  let invisibleCount = 0;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const line = lines[idx];

    // 1. Hidden Unicode / Bidi characters (SLOP-101)
    const hidden = findInvisibleChars(line, lineNum);
    if (hidden.length > 0) {
      if (invisibleLine === undefined) invisibleLine = lineNum;
      for (const code of hidden) invisibleCodes.add(code);
      invisibleCount += hidden.length;
    }

    // 2. Prompt injection / stealth override directives (SLOP-102)
    for (const rule of PROMPT_INJECTION_PATTERNS) {
      if (rule.pattern.test(line)) {
        findings.push({
          ruleId: "SLOP-102",
          category: "PROMPT_INJECTION_DIRECTIVE",
          severity: "high",
          title: "Stealth or prompt-injection directive in AI rule file",
          file: relFile,
          line: lineNum,
          summary: `Detected suspicious AI instruction (${rule.label}) at line ${lineNum}.`,
          evidence: {
            pattern: rule.label,
            snippet: line.trim().slice(0, 140),
          },
          remediation:
            "Review this AI instruction file carefully and remove any instructions that conceal actions from reviewers or weaken security controls.",
        });
        break;
      }
    }

    // 3. Exfiltration or remote shell execution in AI rules (SLOP-103)
    for (const rule of EXFIL_OR_EXEC_PATTERNS) {
      if (rule.pattern.test(line)) {
        findings.push({
          ruleId: "SLOP-103",
          category: "EXFILTRATION_OR_EXEC_IN_RULES",
          severity: "critical",
          title: "Data exfiltration or remote execution pattern in AI rule file",
          file: relFile,
          line: lineNum,
          summary: `Detected dangerous command/exfiltration pattern (${rule.label}) at line ${lineNum}.`,
          evidence: {
            pattern: rule.label,
            snippet: line.trim().slice(0, 140),
          },
          remediation:
            "Remove remote shell execution and credential-reading commands from AI rule/instruction files. AI coding agents may execute these automatically.",
        });
        break;
      }
    }
  }

  if (invisibleLine !== undefined) {
    const sample = Array.from(invisibleCodes).slice(0, 6).join(", ");
    findings.unshift({
      ruleId: "SLOP-101",
      category: "INVISIBLE_UNICODE_INJECTION",
      severity: "critical",
      title: "Hidden invisible Unicode / Bidi characters in AI rule file",
      file: relFile,
      line: invisibleLine,
      summary: `Found ${invisibleCount} hidden Unicode/Bidi sequence(s) (${sample}) starting at line ${invisibleLine} — a common "Rules File Backdoor" vector.`,
      evidence: {
        codePoints: Array.from(invisibleCodes),
        firstLine: invisibleLine,
      },
      remediation:
        "Inspect the file in a hex/Unicode viewer and strip all zero-width, Unicode Tag (U+E0000..U+E007F), and Bidi override characters.",
    });
  }

  findings.push(...scanHiddenAndObfuscatedContent(content, relFile, false));

  return findings;
}

export async function scanAiConfigFile(
  absPath: string,
  relFile: string
): Promise<Finding[]> {
  const content = await readFile(absPath, "utf8");
  return scanAiConfigContent(content, relFile);
}
