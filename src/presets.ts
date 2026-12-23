import { writeFileSync } from "node:fs";
import { log } from "./log.js";
import type { Policy } from "./policy.js";

export const PRESET_NAMES = ["filesystem", "github", "postgres", "stripe"] as const;

export type PresetName = (typeof PRESET_NAMES)[number];

const READ_ONLY = ["read_*", "list_*", "get_*", "search_*", "query"];
const DENY = ["drop_*", "destroy_*", "delete_*", "*shell*", "run_command*", "execute_command*"];
const PAUSE = ["write_*", "update_*", "create_*", "remove_*", "refund_*", "add_*"];

// Anything a preset does not list is paused by defaultAction "dryRun".
function preset(extra: { allow?: string[]; deny?: string[]; dryRun?: string[] }): Policy {
  return {
    version: 1,
    defaultAction: "dryRun",
    allow: [...READ_ONLY, ...(extra.allow ?? [])],
    deny: [...DENY, ...(extra.deny ?? [])],
    dryRun: [...PAUSE, ...(extra.dryRun ?? [])],
    redact: true,
    auditPath: ".toolgate/audit.jsonl",
  };
}

export const PRESETS: Readonly<Record<PresetName, Policy>> = {
  filesystem: preset({
    allow: ["directory_tree"],
    dryRun: ["edit_file", "move_file"],
  }),
  github: preset({
    allow: ["issue_read", "pull_request_read", "actions_list", "actions_get"],
    dryRun: ["*_write", "merge_*", "push_*", "fork_*", "assign_*", "request_*", "actions_run_trigger"],
  }),
  postgres: preset({
    deny: ["truncate_*"],
    dryRun: ["execute_*", "insert_*", "alter_*"],
  }),
  stripe: preset({
    allow: ["stripe_api_read", "stripe_api_search", "stripe_api_details", "fetch_stripe_resources"],
    dryRun: ["stripe_api_write", "cancel_*"],
  }),
};

const DENY_ALL: Policy = {
  version: 1,
  defaultAction: "deny",
  allow: [],
  deny: [],
  dryRun: [],
  redact: true,
  auditPath: ".toolgate/audit.jsonl",
};

export function isPresetName(value: string): value is PresetName {
  return (PRESET_NAMES as readonly string[]).includes(value);
}

/** Returns false, leaving the file untouched, if targetPath already exists. */
export function writeStarterConfig(preset: PresetName | undefined, targetPath: string): boolean {
  const config = preset === undefined ? DENY_ALL : PRESETS[preset];
  try {
    // "wx" checks and creates in one step, and will not write through a symlink.
    writeFileSync(targetPath, `${JSON.stringify(config, null, 2)}\n`, { flag: "wx" });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    log(`${targetPath} already exists; not overwriting it. Move or delete it, then run init again.`);
    return false;
  }
  log(`wrote ${targetPath} (${preset ?? "deny-all"} policy); review it before use`);
  return true;
}
