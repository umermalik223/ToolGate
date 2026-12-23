#!/usr/bin/env node
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import { readAuditTail } from "./audit.js";
import { log } from "./log.js";
import { loadConfig } from "./policy.js";
import { isPresetName, PRESET_NAMES, writeStarterConfig } from "./presets.js";
import { runProxy } from "./proxy.js";

const DEFAULT_CONFIG_PATH = "toolgate.config.json";

const USAGE = `usage:
  toolgate init [--preset ${PRESET_NAMES.join("|")}]
  toolgate audit [--tail <n>]
  toolgate [--config <path>] -- <upstream-cmd> [...upstream-args]`;

class UsageError extends Error {}

function init(args: string[]): number {
  const { values } = parseArgs({ args, options: { preset: { type: "string" } } });
  const { preset } = values;
  if (preset !== undefined && !isPresetName(preset)) {
    throw new UsageError(`unknown preset: ${preset}`);
  }
  return writeStarterConfig(preset, DEFAULT_CONFIG_PATH) ? 0 : 1;
}

async function audit(args: string[]): Promise<number> {
  const { values } = parseArgs({ args, options: { tail: { type: "string", default: "20" } } });
  const tail = Number(values.tail);
  if (!/^[1-9]\d*$/.test(values.tail) || !Number.isSafeInteger(tail)) {
    throw new UsageError("--tail must be a positive integer");
  }
  await readAuditTail(loadConfig(undefined).auditPath, tail);
  return 0;
}

async function proxy(argv: string[]): Promise<number> {
  const separator = argv.indexOf("--");
  if (separator === -1) throw new UsageError("missing -- before the upstream command");

  const { values } = parseArgs({
    args: argv.slice(0, separator),
    options: { config: { type: "string" } },
  });
  // Everything after the first -- belongs to the upstream server, verbatim.
  const [command, ...args] = argv.slice(separator + 1);
  if (!command) throw new UsageError("missing upstream command");

  // Load the policy before anything is spawned, so a bad config fails closed.
  const config = loadConfig(values.config);
  // MCP clients start servers in arbitrary directories, so anchor the log to the config.
  const auditPath = resolve(dirname(values.config ?? DEFAULT_CONFIG_PATH), config.auditPath);
  return runProxy({ config, command, args, auditPath });
}

async function main(argv: string[]): Promise<number> {
  const [first, ...rest] = argv;
  try {
    if (first === "init") return init(rest);
    if (first === "audit") return await audit(rest);
    return await proxy(argv);
  } catch (error) {
    const message = error instanceof Error ? error.message : "unexpected failure";
    const code = (error as NodeJS.ErrnoException).code;
    if (error instanceof UsageError || code?.startsWith("ERR_PARSE_ARGS")) {
      log(`${message}\n${USAGE}`);
      return 2;
    }
    log(message);
    return 1;
  }
}

process.exitCode = await main(process.argv.slice(2));
