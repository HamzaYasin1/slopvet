import type { ScanReport, Severity } from "../types.js";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

/**
 * Generates SARIF 2.1.0 output compatible with GitHub Code Scanning.
 */
export function formatSarifReport(report: ScanReport): string {
  const rulesMap = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string }; help: { text: string } }
  >();

  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.category,
        shortDescription: { text: f.title },
        help: { text: f.remediation },
      });
    }
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: "https://github.com/HamzaYasin1/slopscan",
            rules: Array.from(rulesMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: {
            text: `${f.title}: ${f.summary}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.file,
                },
                region: {
                  startLine: f.line ?? 1,
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            category: f.category,
            evidence: f.evidence,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
