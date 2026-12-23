import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from "node:fs";
import { z } from "zod";

const DEFAULT_CONFIG_PATH = "toolgate.config.json";
const MAX_CONFIG_BYTES = 1024 * 1024;
const DESTRUCTIVE_PATTERNS = [
  "delete_*", "drop_*", "destroy_*", "refund_*", "remove_*", "update_*", "write_*",
];

const actionSchema = z.enum(["allow", "deny", "dryRun"]);
const globsSchema = z.array(z.string().min(1)).default([]);

// Strict: a misspelled key must be an error, never silently ignored.
const policySchema = z.strictObject({
  version: z.literal(1),
  defaultAction: actionSchema.default("dryRun"),
  allow: globsSchema,
  deny: globsSchema,
  dryRun: globsSchema,
  redact: z.boolean().default(true),
  auditPath: z.string().min(1).default(".toolgate/audit.jsonl"),
});

export type Action = z.infer<typeof actionSchema>;
export type Policy = z.infer<typeof policySchema>;

export class ConfigError extends Error {
  override name = "ConfigError";
}

function errorCode(error: unknown): string {
  return (error as NodeJS.ErrnoException).code ?? "unknown error";
}

// Only a truly absent entry counts. A dangling symlink exists, so it fails on read.
function isAbsent(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (error) {
    if (errorCode(error) === "ENOENT") return true;
    throw new ConfigError(`cannot read ${path} (${errorCode(error)})`);
  }
}

function readText(path: string): string {
  let fd: number | undefined;
  try {
    // O_NONBLOCK stops a FIFO at this path from hanging startup.
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const stats = fstatSync(fd);
    if (!stats.isFile()) throw new ConfigError(`${path} is not a regular file`);
    if (stats.size > MAX_CONFIG_BYTES) throw new ConfigError(`${path} is larger than 1 MiB`);
    return new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(fd));
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    throw new ConfigError(`cannot read ${path} (${errorCode(error)})`);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Pass undefined when no --config flag was given. */
export function loadConfig(explicitPath: string | undefined): Policy {
  const path = explicitPath ?? DEFAULT_CONFIG_PATH;
  if (explicitPath === undefined && isAbsent(path)) {
    return policySchema.parse({ version: 1, defaultAction: "deny" });
  }

  const text = readText(path);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    // The parser's message quotes the file, which may hold secrets.
    throw new ConfigError(`${path} is not valid JSON`);
  }

  const result = policySchema.safeParse(raw);
  if (!result.success) {
    const issues = result.error.issues
      .map((issue) => `  ${issue.path.join(".") || "(root)"}: ${issue.message}`)
      .join("\n");
    throw new ConfigError(`${path} is invalid:\n${issues}`);
  }
  return result.data;
}

// Anchored wildcard match without regular expressions, so no catastrophic backtracking.
function matches(pattern: string, name: string): boolean {
  const p = Array.from(pattern);
  const n = Array.from(name);
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < n.length) {
    if (p[i] === "*") {
      star = i++;
      mark = j;
    } else if (i < p.length && (p[i] === "?" || p[i] === n[j])) {
      i++;
      j++;
    } else if (star !== -1) {
      i = star + 1;
      j = ++mark;
    } else {
      return false;
    }
  }
  while (p[i] === "*") i++;
  return i === p.length;
}

export interface Verdict {
  decision: Action;
  rule: string;
}

export function explainTool(policy: Policy, toolName: string): Verdict {
  for (const decision of ["deny", "dryRun", "allow"] as const) {
    const pattern = policy[decision].find((glob) => matches(glob, toolName));
    if (pattern !== undefined) return { decision, rule: `${decision}:${pattern}` };
  }
  // Case-insensitive here because it can only make the outcome more cautious.
  const lower = toolName.toLowerCase();
  const verb = DESTRUCTIVE_PATTERNS.find((glob) => matches(glob, lower));
  if (verb !== undefined) return { decision: "dryRun", rule: `destructive:${verb}` };
  return { decision: policy.defaultAction, rule: "defaultAction" };
}

export function evaluateTool(policy: Policy, toolName: string): Action {
  return explainTool(policy, toolName).decision;
}
