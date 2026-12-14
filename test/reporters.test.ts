import test from "node:test";
import assert from "node:assert/strict";
import type { ScanReport } from "../src/types.js";
import { formatConsoleReport } from "../src/reporters/console.js";
import { formatJsonReport } from "../src/reporters/json.js";
import { formatMarkdownReport } from "../src/reporters/markdown.js";
import { formatSarifReport } from "../src/reporters/sarif.js";

function makeSampleReport(): ScanReport {
  return {
    tool: { name: "slopvet", version: "0.1.0" },
    rootDir: "/tmp/sample",
    startedAt: "2026-12-14T00:00:00.000Z",
    finishedAt: "2026-12-14T00:00:00.050Z",
    durationMs: 50,
    offline: false,
    filesScanned: { aiConfigs: 1, mcpConfigs: 1, ideAndConfigs: 2, manifests: 1 },
    packagesChecked: 3,
    registryErrors: 0,
    summary: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
    findings: [
      {
        ruleId: "SLOP-101",
        category: "INVISIBLE_UNICODE_INJECTION",
        severity: "critical",
        title: "Hidden invisible Unicode / Bidi characters in AI rule file",
        file: ".cursorrules",
        line: 2,
        summary: "Found hidden chars | U+E0049\nline2",
        remediation: "Strip invisible chars.",
      },
      {
        ruleId: "SLOP-002",
        category: "TYPOSQUAT_PACKAGE",
        severity: "high",
        title: "Potential typosquatted npm package",
        file: "package.json",
        line: 6,
        summary: 'Package "expresss" is edit-distance 1 from "express".',
        remediation: 'Replace with "express".',
      },
    ],
  };
}

test("reporters output valid console, json, escaped markdown, and SARIF 2.1.0", () => {
  const report = makeSampleReport();

  const consoleOut = formatConsoleReport(report);
  assert.ok(consoleOut.includes("SLOP-101"));
  assert.ok(consoleOut.includes("CRITICAL=1"));

  const jsonOut = JSON.parse(formatJsonReport(report));
  assert.equal(jsonOut.findings.length, 2);

  const mdOut = formatMarkdownReport(report);
  assert.ok(mdOut.includes("U+E0049 line2"));
  assert.ok(mdOut.includes("\\|"));

  const sarifOut = JSON.parse(formatSarifReport(report));
  assert.equal(sarifOut.version, "2.1.0");
  assert.equal(
    sarifOut.runs[0].tool.driver.informationUri,
    "https://github.com/HamzaYasin1/slopvet"
  );
  assert.equal(sarifOut.runs[0].tool.driver.rules.length, 2);
  assert.equal(sarifOut.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, ".cursorrules");
  assert.equal(sarifOut.runs[0].results[0].locations[0].physicalLocation.region.startLine, 2);
});
