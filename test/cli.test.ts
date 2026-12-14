import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const tsxBin = path.resolve(
  process.cwd(),
  "node_modules",
  ".bin",
  process.platform === "win32" ? "tsx.cmd" : "tsx"
);

async function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(tsxBin, ["src/cli.ts", ...args], {
      cwd: process.cwd(),
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === "number" ? e.code : 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

test("CLI --help exits 0 and prints usage", async () => {
  const res = await runCli(["--help"]);
  assert.equal(res.code, 0);
  assert.ok(res.stdout.includes("slopvet demo"));
  assert.ok(res.stdout.includes("--offline"));
});

test("CLI demo runs self-contained scan and exits 0", async () => {
  const res = await runCli(["demo"]);
  assert.equal(res.code, 0);
  assert.ok(res.stdout.includes("SLOP-001"));
  assert.ok(res.stdout.includes("SLOP-002"));
  assert.ok(res.stdout.includes("SLOP-003"));
  assert.ok(res.stdout.includes("SLOP-101"));
  assert.ok(res.stdout.includes("SLOP-104"));
  assert.ok(res.stdout.includes("SLOP-201"));
  assert.ok(res.stdout.includes("SLOP-204"));
  assert.ok(res.stdout.includes("SLOP-301"));
  assert.ok(res.stdout.includes("SLOP-302"));
  assert.ok(res.stdout.includes("SLOP-303"));
});

test("CLI rejects invalid flags with exit code 2", async () => {
  const badFormat = await runCli(["--offline", "--format", "xml"]);
  assert.equal(badFormat.code, 2);
  assert.ok(badFormat.stderr.includes("--format"));

  const badAge = await runCli(["--offline", "--min-age-days", "-5"]);
  assert.equal(badAge.code, 2);
  assert.ok(badAge.stderr.includes("--min-age-days"));

  const badFailOn = await runCli(["--offline", "--fail-on", "urgent"]);
  assert.equal(badFailOn.code, 2);
  assert.ok(badFailOn.stderr.includes("--fail-on"));
});
