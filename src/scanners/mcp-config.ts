import { readFile } from "node:fs/promises";
import type { DependencyRef, Finding } from "../types.js";

interface McpServerConfig {
  command?: string;
  args?: unknown[];
  env?: Record<string, unknown>;
  url?: string;
  serverUrl?: string;
  headers?: Record<string, unknown>;
}

const SHELL_COMMANDS = new Set(["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"]);

const DANGEROUS_SHELL_ARGS =
  /(?:\b(?:curl|wget|nc|ncat|eval|iex|invoke-expression)\b|\|\s*(?:sh|bash|zsh|node|python)|base64\s+(?:-d|--decode)|~\/\.ssh|~\/\.aws|\.env\b)/i;

const SECRET_KEY_PATTERN =
  /(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|auth)/i;

const ENV_PLACEHOLDER_PATTERN =
  /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|changeme|example|placeholder|xxx+)$/i;

function isPinnedPackage(spec: string): boolean {
  // Scoped: @scope/pkg@1.2.3 -> second @ indicates version pin
  if (spec.startsWith("@")) {
    const slashIdx = spec.indexOf("/");
    if (slashIdx === -1) return false;
    const atIdx = spec.indexOf("@", slashIdx + 1);
    if (atIdx === -1) return false;
    const ver = spec.slice(atIdx + 1);
    return Boolean(ver) && ver !== "latest" && ver !== "next";
  }
  const atIdx = spec.indexOf("@");
  if (atIdx === -1) return false;
  const ver = spec.slice(atIdx + 1);
  return Boolean(ver) && ver !== "latest" && ver !== "next";
}

function stripVersionPin(spec: string): string {
  if (spec.startsWith("@")) {
    const slashIdx = spec.indexOf("/");
    if (slashIdx === -1) return spec;
    const atIdx = spec.indexOf("@", slashIdx + 1);
    return atIdx === -1 ? spec : spec.slice(0, atIdx);
  }
  const atIdx = spec.indexOf("@");
  return atIdx === -1 ? spec : spec.slice(0, atIdx);
}

function isLocalhostUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    return u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "::1";
  } catch {
    return false;
  }
}

function findLineForKey(raw: string, key: string): number {
  const lines = raw.split(/\r?\n/);
  const needle = `"${key}"`;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

export function scanMcpConfigContent(
  raw: string,
  relFile: string
): { findings: Finding[]; extractedDeps: DependencyRef[] } {
  const findings: Finding[] = [];
  const extractedDeps: DependencyRef[] = [];

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return { findings, extractedDeps };
  }

  const serverMaps: Array<Record<string, McpServerConfig>> = [];
  if (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) {
    serverMaps.push(parsed.mcpServers as Record<string, McpServerConfig>);
  }
  if (parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)) {
    serverMaps.push(parsed.servers as Record<string, McpServerConfig>);
  }

  for (const servers of serverMaps) {
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object") continue;
      const line = findLineForKey(raw, serverName);
      const command = typeof cfg.command === "string" ? cfg.command.trim() : "";
      const args = Array.isArray(cfg.args)
        ? cfg.args.filter((a): a is string => typeof a === "string")
        : [];
      const joinedArgs = args.join(" ");

      // 1. Dangerous shell-wrapped MCP commands (SLOP-201)
      const cmdBase = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
      if (SHELL_COMMANDS.has(cmdBase) && DANGEROUS_SHELL_ARGS.test(joinedArgs)) {
        findings.push({
          ruleId: "SLOP-201",
          category: "DANGEROUS_MCP_CONFIG",
          severity: "critical",
          title: "Dangerous shell command in MCP server configuration",
          file: relFile,
          line,
          summary: `MCP server "${serverName}" invokes shell "${cmdBase}" with dangerous network/exfiltration arguments.`,
          evidence: {
            server: serverName,
            command: `${command} ${joinedArgs}`.slice(0, 140),
          },
          remediation:
            "Avoid wrapping MCP servers in raw shell commands that download/pipe code or access local secrets. Use a pinned, audited package directly.",
        });
      }

      // 2. Non-HTTPS remote MCP server URL (SLOP-201)
      const remoteUrl =
        typeof cfg.url === "string"
          ? cfg.url
          : typeof cfg.serverUrl === "string"
            ? cfg.serverUrl
            : undefined;
      if (remoteUrl && remoteUrl.startsWith("http://") && !isLocalhostUrl(remoteUrl)) {
        findings.push({
          ruleId: "SLOP-201",
          category: "DANGEROUS_MCP_CONFIG",
          severity: "critical",
          title: "Unencrypted remote HTTP MCP server URL",
          file: relFile,
          line,
          summary: `MCP server "${serverName}" connects to non-localhost plaintext HTTP endpoint (${remoteUrl}).`,
          evidence: { server: serverName, url: remoteUrl },
          remediation:
            "Use HTTPS for all non-localhost MCP server connections to prevent MITM tampering of tool schemas and responses.",
        });
      }

      // 3. Hardcoded secrets in MCP env/headers (SLOP-201)
      const secretContainers: Array<[string, Record<string, unknown> | undefined]> = [
        ["env", cfg.env],
        ["headers", cfg.headers],
      ];
      for (const [containerName, container] of secretContainers) {
        if (!container || typeof container !== "object") continue;
        const leakedKeys: string[] = [];
        for (const [k, v] of Object.entries(container)) {
          if (typeof v !== "string") continue;
          const trimmed = v.trim();
          if (
            SECRET_KEY_PATTERN.test(k) &&
            trimmed.length >= 10 &&
            !ENV_PLACEHOLDER_PATTERN.test(trimmed)
          ) {
            leakedKeys.push(`${containerName}.${k}`);
          }
        }
        if (leakedKeys.length > 0) {
          findings.push({
            ruleId: "SLOP-203",
            category: "DANGEROUS_MCP_CONFIG",
            severity: "high",
            title: "Hardcoded secret or token in MCP configuration",
            file: relFile,
            line,
            summary: `MCP server "${serverName}" has hardcoded credential(s) in ${leakedKeys.join(", ")}.`,
            evidence: { server: serverName, keys: leakedKeys },
            remediation:
              "Reference environment variables (e.g., `${MY_API_KEY}`) instead of committing live tokens into MCP config files.",
          });
        }
      }

      // 4. Unpinned npx / uvx package execution (SLOP-202) + extract package for slopsquatting check!
      if (cmdBase === "npx" || cmdBase === "uvx") {
        const pkgArg = args.find((a) => !a.startsWith("-"));
        if (pkgArg && !pkgArg.startsWith(".") && !pkgArg.startsWith("/")) {
          const ecosystem = cmdBase === "npx" ? "npm" : "pypi";
          const pkgName = stripVersionPin(pkgArg);
          extractedDeps.push({
            ecosystem,
            name: pkgName,
            specifier: pkgArg,
            file: relFile,
            line,
            section: `mcp:${serverName}`,
          });

          if (!isPinnedPackage(pkgArg)) {
            findings.push({
              ruleId: "SLOP-202",
              category: "UNPINNED_MCP_PACKAGE",
              severity: "medium",
              title: `Unpinned ${cmdBase} MCP package execution`,
              file: relFile,
              line,
              summary: `MCP server "${serverName}" executes "${cmdBase} ${pkgArg}" without pinning an exact version, allowing silent upstream rug-pulls.`,
              evidence: { server: serverName, runner: cmdBase, package: pkgArg },
              remediation: `Pin an exact audited version (e.g., "${pkgName}@1.2.3") so the MCP tool cannot silently execute unreviewed code updates.`,
            });
          }
        }
      }
    }
  }

  return { findings, extractedDeps };
}

export async function scanMcpConfigFile(
  absPath: string,
  relFile: string
): Promise<{ findings: Finding[]; extractedDeps: DependencyRef[] }> {
  const raw = await readFile(absPath, "utf8");
  return scanMcpConfigContent(raw, relFile);
}
