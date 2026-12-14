import type { ScanReport } from "../types.js";

function escapeMd(value: string): string {
  return value.replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
}

function escapeMdCode(value: string): string {
  const single = escapeMd(value);
  if (!single.includes("`")) return `\`${single}\``;
  return `\`\` ${single.replace(/`/g, "\\`")} \`\``;
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];

  lines.push("# slopvet Security Report");
  lines.push("");
  lines.push(
    `- **Files Scanned:** ${report.filesScanned.aiConfigs} AI rule(s), ${report.filesScanned.mcpConfigs} MCP config(s), ${report.filesScanned.ideAndConfigs} IDE/config/asset(s), ${report.filesScanned.manifests} manifest(s)`
  );
  lines.push(`- **Packages Checked:** ${report.packagesChecked}${report.offline ? " (offline mode)" : ""}`);
  if (report.registryErrors > 0) {
    lines.push(`- **Registry Lookup Errors:** ${report.registryErrors}`);
  }
  lines.push(`- **Duration:** ${report.durationMs}ms`);
  lines.push(
    `- **Findings:** ${report.summary.critical} Critical, ${report.summary.high} High, ${report.summary.medium} Medium, ${report.summary.low} Low`
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("No slopsquatted packages, poisoned AI rules, or dangerous MCP configs detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Location | Summary |");
  lines.push("| :--- | :--- | :--- | :--- |");

  for (const f of report.findings) {
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    lines.push(
      `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${escapeMdCode(loc)} | ${escapeMd(f.summary)} |`
    );
  }

  lines.push("");
  lines.push("## Remediation");
  lines.push("");

  for (const f of report.findings) {
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    lines.push(`- **\`${f.ruleId}\` (${escapeMd(loc)}):** ${escapeMd(f.remediation)}`);
  }

  return lines.join("\n");
}
