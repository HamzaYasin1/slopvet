export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type OutputFormat = "console" | "json" | "markdown" | "sarif";

export type Ecosystem = "npm" | "pypi";

export type FindingCategory =
  | "HALLUCINATED_PACKAGE"
  | "TYPOSQUAT_PACKAGE"
  | "NEW_OR_LOW_TRUST_PACKAGE"
  | "INVISIBLE_UNICODE_INJECTION"
  | "PROMPT_INJECTION_DIRECTIVE"
  | "EXFILTRATION_OR_EXEC_IN_RULES"
  | "WHITESPACE_PADDED_PAYLOAD"
  | "DANGEROUS_MCP_CONFIG"
  | "UNPINNED_MCP_PACKAGE"
  | "VSCODE_AUTORUN_OR_PAYLOAD"
  | "SUSPICIOUS_LIFECYCLE_SCRIPT"
  | "FAKE_FONT_PAYLOAD"
  | "OBFUSCATED_CONFIG_LOADER";

export interface Finding {
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  file: string;
  line?: number;
  summary: string;
  evidence?: Record<string, unknown>;
  remediation: string;
}

export interface DependencyRef {
  ecosystem: Ecosystem;
  name: string;
  specifier: string;
  file: string;
  line: number;
  section?: string;
}

export interface RegistryCheckResult {
  ecosystem: Ecosystem;
  name: string;
  exists: boolean;
  ageDays?: number;
  weeklyDownloads?: number;
  versionCount?: number;
  createdAt?: string;
  error?: string;
}

export interface ScanOptions {
  rootDir: string;
  offline?: boolean;
  minAgeDays?: number;
  minWeeklyDownloads?: number;
  concurrency?: number;
  timeoutMs?: number;
  ignoreDirs?: string[];
  registryFetcher?: (dep: DependencyRef, timeoutMs: number) => Promise<RegistryCheckResult>;
}

export interface ScanReport {
  tool: {
    name: string;
    version: string;
  };
  rootDir: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  offline: boolean;
  filesScanned: {
    aiConfigs: number;
    mcpConfigs: number;
    ideAndConfigs: number;
    manifests: number;
  };
  packagesChecked: number;
  registryErrors: number;
  summary: Record<Severity, number>;
  findings: Finding[];
}
