import type { ScanReport, Severity } from "../types.js";

const COLORS: Record<Severity | "reset" | "dim" | "bold" | "green", string> = {
  critical: "\x1b[31;1m",
  high: "\x1b[31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
  info: "\x1b[34m",
  green: "\x1b[32m",
  reset: "\x1b[0m",
  dim: "\x1b[2m",
  bold: "\x1b[1m",
};

export function formatConsoleReport(report: ScanReport): string {
  const lines: string[] = [];

  lines.push(
    `${COLORS.bold}slopvet v${report.tool.version}${COLORS.reset} — Slopsquatting, AI-Config & MCP Security Linter`
  );
  lines.push(
    `${COLORS.dim}Scanned ${report.filesScanned.aiConfigs} AI rule(s), ${report.filesScanned.mcpConfigs} MCP config(s), ${report.filesScanned.ideAndConfigs} IDE/config/asset(s), ${report.filesScanned.manifests} manifest(s), ${report.packagesChecked} package(s) in ${report.durationMs}ms${report.offline ? " (offline)" : ""}${COLORS.reset}`
  );
  if (report.registryErrors > 0) {
    lines.push(
      `${COLORS.medium}WARNING:${COLORS.reset} ${report.registryErrors} registry lookup(s) failed due to network/timeout errors.`
    );
  }
  lines.push("");

  if (report.findings.length === 0) {
    lines.push(
      `${COLORS.green}PASS:${COLORS.reset} No slopsquatted packages, poisoned AI rules, or dangerous MCP configs detected.`
    );
    return lines.join("\n");
  }

  for (const finding of report.findings) {
    const color = COLORS[finding.severity];
    const loc = finding.line ? `${finding.file}:${finding.line}` : finding.file;
    lines.push(
      `${color}[${finding.severity.toUpperCase()}]${COLORS.reset} ${COLORS.bold}${finding.ruleId}${COLORS.reset} — ${finding.title}`
    );
    lines.push(`  File:   ${loc}`);
    lines.push(`  Detail: ${finding.summary}`);
    lines.push(`  Fix:    ${finding.remediation}`);
    lines.push("");
  }

  lines.push(
    `${COLORS.bold}Summary:${COLORS.reset} ` +
      `CRITICAL=${report.summary.critical} ` +
      `HIGH=${report.summary.high} ` +
      `MEDIUM=${report.summary.medium} ` +
      `LOW=${report.summary.low}`
  );

  return lines.join("\n");
}
