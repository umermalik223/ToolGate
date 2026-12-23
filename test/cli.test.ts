import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../cli.js", import.meta.url));

function run(...args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
}

test("usage errors exit 2 and leave stdout empty", () => {
  const cases = [[], ["--"], ["init", "--preset", "nope"], ["audit", "--tail", "0"], ["--bad", "--", "node"]];
  for (const args of cases) {
    const result = run(...args);
    assert.equal(result.status, 2, args.join(" "));
    assert.equal(result.stdout, "");
  }
});

test("a bad config exits 1 before the upstream starts", () => {
  const result = run("--config", "absent.json", "--", "node");
  assert.equal(result.status, 1);
  assert.match(result.stderr, /cannot read absent\.json/);
  assert.equal(result.stdout, "");
});
