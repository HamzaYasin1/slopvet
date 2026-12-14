import { readFile } from "node:fs/promises";
import { POPULAR_NPM_PACKAGES, POPULAR_PYPI_PACKAGES } from "../data/popular-packages.js";
import type { DependencyRef, Ecosystem, Finding } from "../types.js";

const LIFECYCLE_SCRIPT_KEYS = new Set([
  "preinstall",
  "install",
  "postinstall",
  "prepare",
]);

const SUSPICIOUS_SCRIPT_PATTERN =
  /(?:\b(?:curl|wget|nc|ncat|powershell|pwsh|eval)\b|\|\s*(?:sh|bash|zsh|node|python)|base64\s+(?:-d|--decode)|~\/\.ssh|~\/\.aws|~\/\.npmrc|child_process)/i;

const LOCAL_SPECIFIER_PATTERN = /^(?:file:|link:|workspace:|portal:|patch:|\.|\/)/i;

/**
 * Optimal String Alignment (Damerau-Levenshtein) distance: counts insertions,
 * deletions, substitutions, and adjacent transpositions (e.g. "axois" <-> "axios")
 * as distance 1.
 */
export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let best = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = best;
    }
  }
  return dp[a.length][b.length];
}

function normalizePkgName(name: string, ecosystem: Ecosystem): string {
  const lower = name.toLowerCase().trim();
  if (ecosystem === "pypi") {
    return lower.replace(/[_.]+/g, "-");
  }
  return lower;
}

/**
 * Checks whether a package name is a suspicious near-miss (Levenshtein distance 1
 * for short names, or 1..2 for longer names) of a top popular package.
 */
export function findTyposquatMatch(
  name: string,
  ecosystem: Ecosystem
): { target: string; distance: number } | undefined {
  // Skip scoped npm packages for generic typosquat checks (they have org namespaces)
  if (ecosystem === "npm" && name.startsWith("@")) {
    return undefined;
  }

  const normalized = normalizePkgName(name, ecosystem);
  if (normalized.length < 4) return undefined;

  const list = ecosystem === "npm" ? POPULAR_NPM_PACKAGES : POPULAR_PYPI_PACKAGES;
  const popularSet = new Set(list.map((p) => normalizePkgName(p, ecosystem)));
  if (popularSet.has(normalized)) {
    return undefined;
  }

  let best: { target: string; distance: number } | undefined;
  for (const popular of list) {
    const normPop = normalizePkgName(popular, ecosystem);
    if (normPop.length < 4) continue;
    const maxDist = normPop.length >= 8 ? 2 : 1;
    if (Math.abs(normalized.length - normPop.length) > maxDist) continue;

    const dist = levenshtein(normalized, normPop);
    if (dist >= 1 && dist <= maxDist) {
      if (!best || dist < best.distance) {
        best = { target: popular, distance: dist };
      }
    }
  }
  return best;
}

function findLineForJsonKey(raw: string, key: string): number {
  const lines = raw.split(/\r?\n/);
  const needle = `"${key}"`;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

export function parsePackageJsonContent(
  raw: string,
  relFile: string
): { dependencies: DependencyRef[]; scriptFindings: Finding[] } {
  const dependencies: DependencyRef[] = [];
  const scriptFindings: Finding[] = [];

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return { dependencies, scriptFindings };
  }

  const sections = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ] as const;

  for (const section of sections) {
    const block = parsed[section];
    if (!block || typeof block !== "object" || Array.isArray(block)) continue;
    for (const [name, spec] of Object.entries(block as Record<string, unknown>)) {
      if (typeof spec !== "string") continue;
      if (LOCAL_SPECIFIER_PATTERN.test(spec.trim())) continue;
      dependencies.push({
        ecosystem: "npm",
        name: name.trim(),
        specifier: spec.trim(),
        file: relFile,
        line: findLineForJsonKey(raw, name),
        section,
      });
    }
  }

  const scripts = parsed.scripts;
  if (scripts && typeof scripts === "object" && !Array.isArray(scripts)) {
    for (const [scriptName, cmd] of Object.entries(scripts as Record<string, unknown>)) {
      if (!LIFECYCLE_SCRIPT_KEYS.has(scriptName) || typeof cmd !== "string") continue;
      if (SUSPICIOUS_SCRIPT_PATTERN.test(cmd)) {
        scriptFindings.push({
          ruleId: "SLOP-301",
          category: "SUSPICIOUS_LIFECYCLE_SCRIPT",
          severity: "high",
          title: `Suspicious npm lifecycle script (${scriptName})`,
          file: relFile,
          line: findLineForJsonKey(raw, scriptName),
          summary: `Script "${scriptName}" runs potentially dangerous shell/network command during npm install.`,
          evidence: { script: scriptName, command: cmd.slice(0, 140) },
          remediation:
            "Audit this install lifecycle script carefully and avoid executing remote downloads or reading local credentials during installation.",
        });
      }
    }
  }

  return { dependencies, scriptFindings };
}

export async function parsePackageJsonFile(
  absPath: string,
  relFile: string
): Promise<{ dependencies: DependencyRef[]; scriptFindings: Finding[] }> {
  const raw = await readFile(absPath, "utf8");
  return parsePackageJsonContent(raw, relFile);
}

export function parseRequirementsTxtContent(
  raw: string,
  relFile: string
): DependencyRef[] {
  const deps: DependencyRef[] = [];
  const lines = raw.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const withoutComment = lines[idx].split("#")[0].trim();
    if (!withoutComment) continue;
    if (withoutComment.startsWith("-")) continue; // -r, -e, --index-url, etc.
    if (/^(?:https?:|git\+|file:|\.\/|\/)/i.test(withoutComment)) continue;

    // Strip environment markers (; python_version < ...) and extras ([extra])
    const baseSpec = withoutComment.split(";")[0].trim();
    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(baseSpec);
    if (!match) continue;

    deps.push({
      ecosystem: "pypi",
      name: match[1],
      specifier: baseSpec,
      file: relFile,
      line: lineNum,
      section: "requirements",
    });
  }

  return deps;
}

export async function parseRequirementsTxtFile(
  absPath: string,
  relFile: string
): Promise<DependencyRef[]> {
  const raw = await readFile(absPath, "utf8");
  return parseRequirementsTxtContent(raw, relFile);
}

export function checkTyposquatting(deps: DependencyRef[]): Finding[] {
  const findings: Finding[] = [];
  for (const dep of deps) {
    const match = findTyposquatMatch(dep.name, dep.ecosystem);
    if (!match) continue;
    findings.push({
      ruleId: "SLOP-002",
      category: "TYPOSQUAT_PACKAGE",
      severity: "high",
      title: `Potential typosquatted ${dep.ecosystem} package`,
      file: dep.file,
      line: dep.line,
      summary: `Package "${dep.name}" (${dep.ecosystem}) is edit-distance ${match.distance} from popular package "${match.target}".`,
      evidence: {
        ecosystem: dep.ecosystem,
        package: dep.name,
        similarTo: match.target,
        editDistance: match.distance,
      },
      remediation: `Verify you intended "${dep.name}" and not "${match.target}". AI assistants frequently hallucinate near-miss package names targeted by attackers.`,
    });
  }
  return findings;
}
