import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { ConfigError, evaluateTool, loadConfig } from "../src/policy.js";

const original = process.cwd();
const dir = mkdtempSync(join(tmpdir(), "toolgate-"));
process.chdir(dir);
after(() => {
  process.chdir(original);
  rmSync(dir, { recursive: true, force: true });
});

function file(name: string, content: string): string {
  writeFileSync(name, content);
  return name;
}

test("falls back to deny only when no flag is given and no file exists", () => {
  assert.equal(loadConfig(undefined).defaultAction, "deny");
  assert.throws(() => loadConfig("toolgate.config.json"), ConfigError);
});

test("a dangling default config fails closed", { skip: process.platform === "win32" }, () => {
  symlinkSync("nowhere", "toolgate.config.json");
  assert.throws(() => loadConfig(undefined), ConfigError);
  rmSync("toolgate.config.json");
});

test("applies schema defaults", () => {
  const policy = loadConfig(file("min.json", '{"version":1}'));
  assert.equal(policy.defaultAction, "dryRun");
  assert.equal(policy.redact, true);
  assert.equal(policy.auditPath, ".toolgate/audit.jsonl");
});

test("rejects bad input without leaking it", () => {
  assert.throws(() => loadConfig(file("typo.json", '{"version":1,"denny":[]}')), /denny/);
  assert.throws(
    () => loadConfig(file("bad.json", '{"token": s3cret}')),
    (error: unknown) => error instanceof ConfigError && !error.message.includes("s3cret"),
  );
});

test("follows precedence and glob rules", () => {
  const policy = loadConfig(file("p.json", JSON.stringify({
    version: 1,
    defaultAction: "allow",
    deny: ["drop_*"],
    dryRun: ["drop_*", "send_?"],
    allow: ["send_*", "delete_temp", "a*b*c"],
  })));
  const expected = {
    drop_table: "deny",
    send_x: "dryRun",
    send_xy: "allow",
    delete_temp: "allow",
    delete_user: "dryRun",
    Delete_user: "dryRun",
    "a-b-b-c": "allow",
    unknown: "allow",
  };
  for (const [name, action] of Object.entries(expected)) {
    assert.equal(evaluateTool(policy, name), action, name);
  }
});
