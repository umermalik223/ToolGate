import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { appendAuditEvent } from "../src/audit.js";

const dir = mkdtempSync(join(tmpdir(), "toolgate-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const path = join(dir, ".toolgate", "audit.jsonl");
const cli = fileURLToPath(new URL("../cli.js", import.meta.url));

test("hashes canonical args, and audit prints the tail", () => {
  const event = { decision: "deny", rule: "deny:drop_*", redactedCount: 0 } as const;
  appendAuditEvent(path, { ...event, tool: "first", args: { b: 2, a: { d: "s3cret", c: 1 } } });
  appendAuditEvent(path, { ...event, tool: "second\u001b[2J", args: { a: { c: 1, d: "s3cret" }, b: 2 } });

  const raw = readFileSync(path, "utf8");
  assert.ok(!raw.includes("s3cret"));
  const [one, two] = raw.trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(one.argHash, two.argHash);
  assert.match(one.argHash, /^[0-9a-f]{64}$/);

  const result = spawnSync(process.execPath, [cli, "audit", "--tail", "1"], { cwd: dir, encoding: "utf8" });
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim().split("\n").length, 1);
  assert.ok(result.stdout.includes("second\\u{1b}"));
  assert.ok(!result.stdout.includes("\u001b"));
});
