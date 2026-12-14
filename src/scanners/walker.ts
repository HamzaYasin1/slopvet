import { readdir } from "node:fs/promises";
import path from "node:path";

const DEFAULT_IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  "coverage",
  "venv",
  ".venv",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  "target",
  "vendor",
]);

const AI_CONFIG_BASENAMES = new Set([
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  ".aider.conf.yml",
  "claude.md",
  "agents.md",
  "gemini.md",
  "skill.md",
  "copilot-instructions.md",
]);

const MCP_CONFIG_BASENAMES = new Set([
  "mcp.json",
  ".mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json",
]);

export interface DiscoveredFiles {
  aiConfigs: string[];
  mcpConfigs: string[];
  packageJsons: string[];
  requirementsTxts: string[];
}

function isAiConfigFile(relPosix: string, baseLower: string): boolean {
  if (AI_CONFIG_BASENAMES.has(baseLower)) {
    return true;
  }
  if (relPosix.startsWith(".cursor/rules/") && (baseLower.endsWith(".mdc") || baseLower.endsWith(".md"))) {
    return true;
  }
  if (relPosix.includes("/.cursor/rules/") && (baseLower.endsWith(".mdc") || baseLower.endsWith(".md"))) {
    return true;
  }
  if (
    (relPosix.startsWith(".github/instructions/") || relPosix.includes("/.github/instructions/")) &&
    baseLower.endsWith(".md")
  ) {
    return true;
  }
  if (
    (relPosix.startsWith(".claude/") || relPosix.includes("/.claude/")) &&
    (baseLower === "settings.json" || baseLower === "settings.local.json" || baseLower.endsWith(".md"))
  ) {
    return true;
  }
  return false;
}

function isMcpConfigFile(relPosix: string, baseLower: string): boolean {
  if (MCP_CONFIG_BASENAMES.has(baseLower)) {
    return true;
  }
  if (
    (relPosix.endsWith(".cursor/mcp.json") ||
      relPosix.endsWith(".vscode/mcp.json") ||
      relPosix.endsWith(".claude/mcp.json"))
  ) {
    return true;
  }
  return false;
}

export async function discoverFiles(
  rootDir: string,
  extraIgnoreDirs: string[] = []
): Promise<DiscoveredFiles> {
  const ignored = new Set(DEFAULT_IGNORED_DIRS);
  for (const dir of extraIgnoreDirs) {
    if (dir.trim()) ignored.add(dir.trim());
  }

  const out: DiscoveredFiles = {
    aiConfigs: [],
    mcpConfigs: [],
    packageJsons: [],
    requirementsTxts: [],
  };

  async function walk(currentDir: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (ignored.has(entry.name)) continue;
        await walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;

      const rel = path.relative(rootDir, fullPath);
      const relPosix = rel.split(path.sep).join("/").toLowerCase();
      const baseLower = entry.name.toLowerCase();

      if (isMcpConfigFile(relPosix, baseLower)) {
        out.mcpConfigs.push(fullPath);
      } else if (isAiConfigFile(relPosix, baseLower)) {
        out.aiConfigs.push(fullPath);
      }

      if (baseLower === "package.json") {
        out.packageJsons.push(fullPath);
      } else if (
        baseLower === "requirements.txt" ||
        (baseLower.startsWith("requirements-") && baseLower.endsWith(".txt")) ||
        (baseLower.startsWith("requirements.") && baseLower.endsWith(".txt"))
      ) {
        out.requirementsTxts.push(fullPath);
      }
    }
  }

  await walk(rootDir);

  out.aiConfigs.sort();
  out.mcpConfigs.sort();
  out.packageJsons.sort();
  out.requirementsTxts.sort();
  return out;
}
