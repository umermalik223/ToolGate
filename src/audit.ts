import { createHash } from "node:crypto";
import { appendFileSync, createReadStream, mkdirSync, statSync } from "node:fs";
import { dirname } from "node:path";
import { createInterface } from "node:readline";
import { z } from "zod";
import { log } from "./log.js";
import type { Action } from "./policy.js";

export interface AuditEvent {
  tool: string;
  decision: Action;
  rule: string;
  args: unknown; // hashed, never written
  redactedCount: number;
}

const entrySchema = z.object({
  ts: z.string(),
  tool: z.string(),
  decision: z.enum(["allow", "deny", "dryRun"]),
  rule: z.string(),
  argHash: z.string(),
  redactedCount: z.number(),
});

// JSON with object keys sorted at every depth.
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const record = value as Record<string, unknown>;
  const members = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`);
  return `{${members.join(",")}}`;
}

/** Synchronous and throwing, so a caller can refuse to forward an unaudited call. */
export function appendAuditEvent(auditPath: string, event: AuditEvent): void {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    tool: event.tool,
    decision: event.decision,
    rule: event.rule,
    argHash: createHash("sha256").update(canonical(event.args ?? {})).digest("hex"),
    redactedCount: event.redactedCount,
  });
  mkdirSync(dirname(auditPath), { recursive: true, mode: 0o700 });
  appendFileSync(auditPath, `${line}\n`, { mode: 0o600 });
}

// Tool names are untrusted: keep them from driving the terminal.
function printable(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (char) =>
    `\\u{${char.codePointAt(0)!.toString(16)}}`);
}

function format(line: string): string | undefined {
  try {
    const entry = entrySchema.parse(JSON.parse(line));
    return [
      printable(entry.ts),
      entry.decision.padEnd(6),
      printable(entry.tool),
      `rule=${printable(entry.rule)}`,
      `args=${printable(entry.argHash.slice(0, 12))}`,
      `redacted=${entry.redactedCount}`,
    ].join("  ");
  } catch {
    return undefined;
  }
}

/** Writes to stdout: only for the standalone `toolgate audit` command. */
export async function readAuditTail(auditPath: string, limit = 20): Promise<void> {
  try {
    if (!statSync(auditPath).isFile()) throw new Error(`${auditPath} is not a regular file`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    log(`no audit log at ${auditPath}`);
    return;
  }

  const tail: string[] = [];
  const lines = createInterface({ input: createReadStream(auditPath), crlfDelay: Infinity });
  for await (const line of lines) {
    if (line === "") continue;
    tail.push(line);
    if (tail.length > limit) tail.shift();
  }

  for (const line of tail) {
    const formatted = format(line);
    if (formatted === undefined) log("skipped a malformed audit line");
    else process.stdout.write(`${formatted}\n`);
  }
}
