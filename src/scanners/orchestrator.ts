import { readFileSync } from "node:fs";
import path from "node:path";
import type {
  DependencyRef,
  Finding,
  RegistryCheckResult,
  ScanOptions,
  ScanReport,
  Severity,
} from "../types.js";
import { scanAiConfigFile } from "./ai-config.js";
import {
  checkTyposquatting,
  parsePackageJsonFile,
  parseRequirementsTxtFile,
} from "./dependencies.js";
import {
  scanFontFile,
  scanProjectConfigFile,
  scanVscodeFile,
} from "./ide-supply-chain.js";
import { scanMcpConfigFile } from "./mcp-config.js";
import { defaultRegistryFetcher } from "./registry.js";
import { discoverFiles } from "./walker.js";

function loadToolVersion(): string {
  try {
    const pkgPath = new URL("../../package.json", import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: string };
    return parsed.version ?? "0.1.0";
  } catch {
    return "0.1.0";
  }
}

const TOOL_VERSION = loadToolVersion();

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function toRelPosix(rootDir: string, absPath: string): string {
  return path.relative(rootDir, absPath).split(path.sep).join("/") || path.basename(absPath);
}

export async function runScan(options: ScanOptions): Promise<ScanReport> {
  const started = new Date();
  const startMs = performance.now();

  const rootDir = path.resolve(options.rootDir);
  const offline = Boolean(options.offline);
  const minAgeDays =
    typeof options.minAgeDays === "number" &&
    Number.isFinite(options.minAgeDays) &&
    options.minAgeDays >= 0
      ? Math.floor(options.minAgeDays)
      : 30;
  const minWeeklyDownloads =
    typeof options.minWeeklyDownloads === "number" &&
    Number.isFinite(options.minWeeklyDownloads) &&
    options.minWeeklyDownloads >= 0
      ? Math.floor(options.minWeeklyDownloads)
      : 50;
  const concurrency =
    typeof options.concurrency === "number" &&
    Number.isFinite(options.concurrency) &&
    options.concurrency >= 1
      ? Math.floor(options.concurrency)
      : 6;
  const timeoutMs =
    typeof options.timeoutMs === "number" &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs >= 1
      ? Math.floor(options.timeoutMs)
      : 6000;
  const fetcher = options.registryFetcher ?? defaultRegistryFetcher;

  const discovered = await discoverFiles(rootDir, options.ignoreDirs ?? []);
  const findings: Finding[] = [];
  const allDeps: DependencyRef[] = [];

  // 1. Scan AI rule/instruction files
  for (const absPath of discovered.aiConfigs) {
    const rel = toRelPosix(rootDir, absPath);
    const fileFindings = await scanAiConfigFile(absPath, rel);
    findings.push(...fileFindings);
  }

  // 2. Scan MCP server config files (+ extract npx/uvx packages for slopsquatting check)
  for (const absPath of discovered.mcpConfigs) {
    const rel = toRelPosix(rootDir, absPath);
    const { findings: mcpFindings, extractedDeps } = await scanMcpConfigFile(absPath, rel);
    findings.push(...mcpFindings);
    allDeps.push(...extractedDeps);
  }

  // 2b. Scan VS Code / Cursor workspace files, fake fonts, and project config files
  for (const absPath of discovered.vscodeFiles) {
    const rel = toRelPosix(rootDir, absPath);
    findings.push(...(await scanVscodeFile(absPath, rel)));
  }
  for (const absPath of discovered.fontFiles) {
    const rel = toRelPosix(rootDir, absPath);
    findings.push(...(await scanFontFile(absPath, rel)));
  }
  for (const absPath of discovered.projectConfigs) {
    const rel = toRelPosix(rootDir, absPath);
    findings.push(...(await scanProjectConfigFile(absPath, rel)));
  }

  // 3. Parse package.json files (+ lifecycle scripts)
  for (const absPath of discovered.packageJsons) {
    const rel = toRelPosix(rootDir, absPath);
    const { dependencies, scriptFindings } = await parsePackageJsonFile(absPath, rel);
    allDeps.push(...dependencies);
    findings.push(...scriptFindings);
  }

  // 4. Parse requirements.txt files
  for (const absPath of discovered.requirementsTxts) {
    const rel = toRelPosix(rootDir, absPath);
    const pyDeps = await parseRequirementsTxtFile(absPath, rel);
    allDeps.push(...pyDeps);
  }

  // 5. Offline Levenshtein typosquatting check
  findings.push(...checkTyposquatting(allDeps));

  // 6. Online npm / PyPI slopsquatting & package-age check
  let registryErrors = 0;
  const uniqueMap = new Map<string, DependencyRef[]>();
  for (const dep of allDeps) {
    const key = `${dep.ecosystem}:${dep.name.toLowerCase()}`;
    const list = uniqueMap.get(key) ?? [];
    list.push(dep);
    uniqueMap.set(key, list);
  }

  const uniqueKeys = Array.from(uniqueMap.keys());
  if (!offline && uniqueKeys.length > 0) {
    const resultsMap = new Map<string, RegistryCheckResult>();
    let cursor = 0;

    async function worker(): Promise<void> {
      while (cursor < uniqueKeys.length) {
        const key = uniqueKeys[cursor++];
        const sample = uniqueMap.get(key)![0];
        const res = await fetcher(sample, timeoutMs);
        resultsMap.set(key, res);
      }
    }

    const workerCount = Math.min(concurrency, uniqueKeys.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    for (const key of uniqueKeys) {
      const result = resultsMap.get(key);
      const refs = uniqueMap.get(key)!;
      if (!result) continue;

      if (result.error) {
        registryErrors++;
        continue;
      }

      if (!result.exists) {
        for (const dep of refs) {
          findings.push({
            ruleId: "SLOP-001",
            category: "HALLUCINATED_PACKAGE",
            severity: "critical",
            title: `Unregistered / hallucinated ${dep.ecosystem} package (slopsquatting target)`,
            file: dep.file,
            line: dep.line,
            summary: `Package "${dep.name}" does not exist on ${dep.ecosystem} (HTTP 404). Attackers register LLM-hallucinated names to execute malware on install.`,
            evidence: { ecosystem: dep.ecosystem, package: dep.name, exists: false },
            remediation: `Remove "${dep.name}" or replace it with the verified official package name before running install.`,
          });
        }
        continue;
      }

      const isTooNew =
        typeof result.ageDays === "number" && result.ageDays < minAgeDays;
      const isLowDownloads =
        typeof result.weeklyDownloads === "number" &&
        result.weeklyDownloads < minWeeklyDownloads;

      if (isTooNew || (isLowDownloads && (result.versionCount ?? 99) <= 2)) {
        const severity: Severity = isTooNew && isLowDownloads ? "high" : "medium";
        const reasons: string[] = [];
        if (isTooNew) reasons.push(`published ${result.ageDays} day(s) ago (< ${minAgeDays}d)`);
        if (isLowDownloads)
          reasons.push(`${result.weeklyDownloads} weekly downloads (< ${minWeeklyDownloads})`);
        if (result.versionCount !== undefined && result.versionCount <= 2) {
          reasons.push(`only ${result.versionCount} version(s)`);
        }

        for (const dep of refs) {
          findings.push({
            ruleId: "SLOP-003",
            category: "NEW_OR_LOW_TRUST_PACKAGE",
            severity,
            title: `Newly published or low-trust ${dep.ecosystem} package`,
            file: dep.file,
            line: dep.line,
            summary: `Package "${dep.name}" (${dep.ecosystem}) looks suspicious: ${reasons.join(", ")}.`,
            evidence: {
              ecosystem: dep.ecosystem,
              package: dep.name,
              ageDays: result.ageDays,
              weeklyDownloads: result.weeklyDownloads,
              versionCount: result.versionCount,
            },
            remediation: `Verify the maintainer, source repository, and publisher history of "${dep.name}" before installing it in production.`,
          });
        }
      }
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return (a.line ?? 0) - (b.line ?? 0);
  });

  const summary: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    summary[f.severity]++;
  }

  return {
    tool: {
      name: "slopvet",
      version: TOOL_VERSION,
    },
    rootDir,
    startedAt: started.toISOString(),
    finishedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - startMs),
    offline,
    filesScanned: {
      aiConfigs: discovered.aiConfigs.length,
      mcpConfigs: discovered.mcpConfigs.length,
      ideAndConfigs:
        discovered.vscodeFiles.length +
        discovered.fontFiles.length +
        discovered.projectConfigs.length,
      manifests: discovered.packageJsons.length + discovered.requirementsTxts.length,
    },
    packagesChecked: uniqueKeys.length,
    registryErrors,
    summary,
    findings,
  };
}
