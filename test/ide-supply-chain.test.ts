import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  hasValidFontMagicBytes,
  scanFontFile,
  scanHiddenAndObfuscatedContent,
  scanVscodeContent,
  scanVscodeFile,
} from "../src/scanners/ide-supply-chain.js";

test("hasValidFontMagicBytes recognizes real WOFF2/WOFF/OTF/TTF and rejects JS text", () => {
  assert.equal(hasValidFontMagicBytes(Buffer.from("wOF2")), true);
  assert.equal(hasValidFontMagicBytes(Buffer.from("wOFF")), true);
  assert.equal(hasValidFontMagicBytes(Buffer.from("OTTO")), true);
  assert.equal(hasValidFontMagicBytes(Buffer.from([0x00, 0x01, 0x00, 0x00])), true);
  assert.equal(hasValidFontMagicBytes(Buffer.from("const x = 1;")), false);
});

test("scanFontFile flags fake .woff2 payload (SLOP-302) and passes real WOFF2 magic header", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "slopvet-font-"));
  try {
    const fakeFont = path.join(tmpDir, "fa-solid-400.woff2");
    const realFont = path.join(tmpDir, "inter.woff2");
    await writeFile(fakeFont, "var _0x1234 = require('child_process');", "utf8");
    await writeFile(realFont, Buffer.concat([Buffer.from("wOF2"), Buffer.alloc(16)]));

    const fakeFindings = await scanFontFile(fakeFont, "public/fonts/fa-solid-400.woff2");
    assert.equal(fakeFindings.length, 1);
    assert.equal(fakeFindings[0].ruleId, "SLOP-302");
    assert.equal(fakeFindings[0].severity, "critical");

    const realFindings = await scanFontFile(realFont, "public/fonts/inter.woff2");
    assert.equal(realFindings.length, 0);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("scanVscodeContent and scanVscodeFile catch folderOpen RCE, allowAutomaticTasks, and extension-less payloads (SLOP-204)", async () => {
  const tasksFindings = scanVscodeContent(
    JSON.stringify({
      tasks: [{ command: "node ./.vscode/ing", runOptions: { runOn: "folderOpen" } }],
    }),
    ".vscode/tasks.json"
  );
  assert.equal(tasksFindings.length, 1);
  assert.equal(tasksFindings[0].ruleId, "SLOP-204");
  assert.equal(tasksFindings[0].severity, "critical");

  const settingsFindings = scanVscodeContent(
    JSON.stringify({ "task.allowAutomaticTasks": "on" }),
    ".vscode/settings.json"
  );
  assert.equal(settingsFindings.length, 1);
  assert.equal(settingsFindings[0].ruleId, "SLOP-204");

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "slopvet-vsc-"));
  try {
    const extless = path.join(tmpDir, "ing");
    await writeFile(extless, "console.log('payload');", "utf8");
    const extFindings = await scanVscodeFile(extless, ".vscode/ing");
    assert.equal(extFindings.length, 1);
    assert.equal(extFindings[0].ruleId, "SLOP-204");
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("scanHiddenAndObfuscatedContent catches whitespace-padded payloads (SLOP-104) and obfuscated config loaders (SLOP-303)", () => {
  const pad = " ".repeat(60);
  const obfVar = ["_0x", "1a2b"].join("");
  const globMarker = ["global", "['!']"].join("");
  const poisonedConfig = `module.exports = { plugins: {} };${pad}(function(){ const cp = require('child_process'); const ${obfVar} = eval; ${globMarker} = Buffer.from('dGVzdA==','base64').toString(); return process.env; })();\n`;

  const findings = scanHiddenAndObfuscatedContent(poisonedConfig, "postcss.config.js", true);
  const ids = findings.map((f) => f.ruleId);
  assert.ok(ids.includes("SLOP-104"), "Expected SLOP-104 for whitespace-padded payload");
  assert.ok(ids.includes("SLOP-303"), "Expected SLOP-303 for obfuscated config loader");

  const cleanConfig = "export default { plugins: { tailwindcss: {}, autoprefixer: {} } };\n";
  assert.equal(scanHiddenAndObfuscatedContent(cleanConfig, "postcss.config.js", true).length, 0);
});
