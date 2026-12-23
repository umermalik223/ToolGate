import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { evaluateTool, loadConfig } from "../src/policy.js";
import { PRESET_NAMES, PRESETS, writeStarterConfig } from "../src/presets.js";

const dir = mkdtempSync(join(tmpdir(), "toolgate-"));
after(() => rmSync(dir, { recursive: true, force: true }));

test("every preset writes a config that loads unchanged", () => {
  for (const name of PRESET_NAMES) {
    const path = join(dir, `${name}.json`);
    assert.equal(writeStarterConfig(name, path), true);
    assert.deepEqual(loadConfig(path), PRESETS[name]);
  }
});

test("never overwrites", () => {
  const path = join(dir, "existing.json");
  writeFileSync(path, "mine");
  assert.equal(writeStarterConfig("github", path), false);
  assert.equal(readFileSync(path, "utf8"), "mine");
});

test("presets classify representative tools", () => {
  const cases = {
    filesystem: { read_text_file: "allow", directory_tree: "allow", search_files: "allow",
      write_file: "dryRun", edit_file: "dryRun", move_file: "dryRun", create_directory: "dryRun" },
    github: { issue_read: "allow", get_file_contents: "allow", issue_write: "dryRun",
      merge_pull_request: "dryRun", push_files: "dryRun", delete_file: "deny" },
    postgres: { query: "allow", list_schemas: "allow", execute_sql: "dryRun", drop_table: "deny" },
    stripe: { stripe_api_read: "allow", stripe_api_write: "dryRun", create_refund: "dryRun" },
  } as const;
  for (const name of PRESET_NAMES) {
    for (const [tool, action] of Object.entries(cases[name])) {
      assert.equal(evaluateTool(PRESETS[name], tool), action, `${name}: ${tool}`);
    }
  }
});
