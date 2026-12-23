import { spawn } from "node:child_process";
import { constants } from "node:os";
import type { Readable, Writable } from "node:stream";
import { appendAuditEvent } from "./audit.js";
import { log } from "./log.js";
import { explainTool, type Policy, type Verdict } from "./policy.js";
import { redact } from "./redact.js";

export interface ProxyOptions {
  config: Policy;
  command: string;
  args: readonly string[];
  auditPath: string;
}

type Id = string | number;
type Message = Record<string, unknown>;

interface Pending {
  id: Id;
  method: string;
  toolName?: string;
  args?: unknown;
}

const MAX_LINE_BYTES = 32 * 1024 * 1024;
const GRACE_MS = 5000;

function isObject(value: unknown): value is Message {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isId(value: unknown): value is Id {
  return typeof value === "string" || typeof value === "number";
}

// Keeps the number 1 and the string "1" distinct.
const keyOf = (id: Id): string => JSON.stringify(id);

/** Splits on the \n byte, which never occurs inside a multi-byte UTF-8 character. */
function readLines(source: Readable, onLine: (line: string) => void, onBad: (why: string) => void): void {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let parts: Buffer[] = [];
  let size = 0;
  let discarding = false;

  const add = (part: Buffer): void => {
    if (discarding) return;
    size += part.length;
    if (size > MAX_LINE_BYTES) {
      discarding = true;
      parts = [];
      onBad("line exceeds the size limit");
    } else {
      parts.push(part);
    }
  };

  source.on("data", (chunk: Buffer) => {
    let start = 0;
    for (let end = chunk.indexOf(10); end !== -1; end = chunk.indexOf(10, start)) {
      add(chunk.subarray(start, end));
      if (!discarding) {
        let line: string | undefined;
        try {
          line = decoder.decode(Buffer.concat(parts));
        } catch {
          onBad("line is not valid UTF-8");
        }
        if (line !== undefined && line.trim() !== "") onLine(line);
      }
      parts = [];
      size = 0;
      discarding = false;
      start = end + 1;
    }
    add(chunk.subarray(start));
  });
}

/** Writes JSON lines, pausing the producer while the destination is full. */
function writer(destination: Writable, source: Readable): (message: Message) => void {
  let waiting = false;
  return (message) => {
    if (!destination.writable) return;
    if (!destination.write(`${JSON.stringify(message)}\n`) && !waiting) {
      waiting = true;
      source.pause();
      destination.once("drain", () => {
        waiting = false;
        source.resume();
      });
    }
  };
}

export function runProxy({ config, command, args, auditPath }: ProxyOptions): Promise<number> {
  return new Promise((resolve) => {
    const child = spawn(command, [...args], { stdio: ["pipe", "pipe", "pipe"] });
    const pending = new Map<string, Pending>();
    const timers: NodeJS.Timeout[] = [];

    const toUpstream = writer(child.stdin, process.stdin);
    const reply = writer(process.stdout, process.stdin);
    const relay = writer(process.stdout, child.stdout);

    const fail = (id: Id | null, code: number, message: string, data?: Message): void =>
      reply({ jsonrpc: "2.0", id, error: { code, message, data } });

    const later = (ms: number, action: () => void): void => {
      timers.push(setTimeout(action, ms));
    };

    const stop = (signal: NodeJS.Signals): void => {
      child.kill(signal);
      later(GRACE_MS, () => child.kill("SIGKILL"));
    };

    function audit(tool: string, verdict: Verdict, toolArgs: unknown, redactedCount: number): boolean {
      try {
        appendAuditEvent(auditPath, { tool, ...verdict, args: toolArgs, redactedCount });
        return true;
      } catch (error) {
        log(`audit write failed (${(error as NodeJS.ErrnoException).code ?? "unknown error"})`);
        return false;
      }
    }

    function callTool(id: Id | undefined, params: unknown): void {
      const name = isObject(params) ? params.name : undefined;
      const toolArgs = isObject(params) ? params.arguments : undefined;
      if (!isObject(params) || typeof name !== "string" || name === "" ||
          (toolArgs !== undefined && !isObject(toolArgs))) {
        if (id !== undefined) fail(id, -32602, "Invalid tools/call params");
        return;
      }

      // A call without an id cannot be answered or tracked, so it never runs.
      if (id === undefined) {
        audit(name, { decision: "deny", rule: "notification" }, toolArgs, 0);
        log("dropped a tools/call sent as a notification");
        return;
      }

      const verdict = explainTool(config, name);
      const shown = verdict.decision === "dryRun" ? redact(toolArgs ?? {}) : undefined;
      const audited = audit(name, verdict, toolArgs, shown?.count ?? 0);

      if (verdict.decision === "deny") {
        fail(id, -32001, "Tool blocked by toolgate policy", { tool: name, rule: verdict.rule });
      } else if (!audited) {
        fail(id, -32603, "toolgate could not write the audit log; call not executed");
      } else if (shown) {
        const text = [
          "toolgate dry run: this tool was NOT executed.",
          `Tool: ${redact(name).value}`,
          `Matched rule: ${verdict.rule}`,
          `Arguments: ${JSON.stringify(shown.value, null, 2)}`,
          "Execution is paused for human approval. Do not assume any effect happened or retry.",
          "Ask the user to review this call; they can run it themselves or change the toolgate policy.",
        ].join("\n");
        reply({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: false } });
      } else {
        pending.set(keyOf(id), { id, method: "tools/call", toolName: name, args: toolArgs });
        // Forward only the fields that were evaluated.
        toUpstream({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name, arguments: toolArgs, _meta: params._meta },
        });
      }
    }

    function fromClient(message: unknown): void {
      // Arrays (JSON-RPC batches) are refused: they could carry unchecked calls.
      if (!isObject(message) || message.jsonrpc !== "2.0") {
        return fail(null, -32600, "Invalid request");
      }
      const { id, method, params } = message;
      if (id !== undefined && !isId(id)) return fail(null, -32600, "Invalid request id");

      if (method === undefined) {
        // The client's answer to a server request, such as roots/list.
        if (id === undefined) return fail(null, -32600, "Invalid request");
        return toUpstream({ jsonrpc: "2.0", id, result: message.result, error: message.error });
      }
      if (typeof method !== "string") return fail(id ?? null, -32600, "Invalid method");
      // Reusing a live id could strip filtering or redaction from the first request.
      if (id !== undefined && pending.has(keyOf(id))) {
        return fail(null, -32600, "Request id is already in flight");
      }
      if (method === "tools/call") return callTool(id, params);

      if (id !== undefined) pending.set(keyOf(id), { id, method });
      toUpstream({ jsonrpc: "2.0", id, method, params });
    }

    function filterTools(result: unknown): Message {
      if (!isObject(result) || !Array.isArray(result.tools)) {
        throw new Error("malformed tools/list result");
      }
      const tools = result.tools.flatMap((tool: unknown) => {
        if (!isObject(tool) || typeof tool.name !== "string") return [];
        const { decision } = explainTool(config, tool.name);
        if (decision === "deny") return [];
        if (decision !== "dryRun") return [tool];
        // A dry-run reply has no structuredContent, so do not promise a schema.
        const { outputSchema: _omitted, ...rest } = tool;
        return [rest];
      });
      return { ...result, tools };
    }

    function fromUpstream(message: unknown): void {
      if (!isObject(message) || message.jsonrpc !== "2.0") {
        return log("dropped an invalid message from upstream");
      }
      const { id, method, params } = message;
      if (method !== undefined) {
        // A server request or notification. Any result or error field is stripped.
        return relay({ jsonrpc: "2.0", id, method, params });
      }

      const request = isId(id) ? pending.get(keyOf(id)) : undefined;
      const hasError = message.error !== undefined;
      if (!request || (!hasError && message.result === undefined)) {
        return log("dropped an unmatched or empty response from upstream");
      }
      pending.delete(keyOf(request.id));

      try {
        let payload: unknown = hasError ? message.error : message.result;
        if (request.method === "tools/list" && !hasError) payload = filterTools(payload);
        if (request.method === "tools/call" && config.redact) {
          const { value, count } = redact(payload);
          payload = value;
          if (count > 0) {
            const verdict: Verdict = { decision: "allow", rule: "result-redaction" };
            audit(request.toolName ?? "", verdict, request.args, count);
          }
        }
        relay({ jsonrpc: "2.0", id: request.id, [hasError ? "error" : "result"]: payload });
      } catch {
        log(`could not safely process a ${request.method} response`);
        fail(request.id, -32603, "toolgate could not process the upstream response");
      }
    }

    function listen(
      source: Readable,
      handle: (message: unknown) => void,
      reject: (why: string) => void,
    ): void {
      readLines(source, (line) => {
        let message: unknown;
        try {
          message = JSON.parse(line);
        } catch {
          return reject("malformed JSON");
        }
        try {
          handle(message);
        } catch {
          log("failed to process a message; it was dropped");
          if (isObject(message) && isId(message.id) && message.method !== undefined) {
            fail(message.id, -32603, "toolgate internal error");
          }
        }
      }, reject);
    }

    listen(process.stdin, fromClient, (why) => {
      log(`rejected client input: ${why}`);
      fail(null, -32700, "Parse error");
    });
    listen(child.stdout, fromUpstream, (why) => log(`dropped upstream output: ${why}`));
    child.stderr.pipe(process.stderr, { end: false });

    const onInputEnd = (): void => {
      child.stdin.end();
      later(GRACE_MS, () => stop("SIGTERM"));
    };
    const onOutputError = (): void => {
      log("client output closed");
      stop("SIGTERM");
    };
    process.stdin.on("end", onInputEnd);
    process.stdout.on("error", onOutputError);
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    child.stdin.on("error", () => log("upstream stdin closed"));

    let startFailed = false;
    child.on("error", (error: NodeJS.ErrnoException) => {
      if (child.pid === undefined) startFailed = true;
      log(`upstream process error (${error.code ?? "unknown"})`);
    });
    // A grandchild can hold the pipes open after the child has exited.
    child.on("exit", () => {
      later(GRACE_MS, () => {
        child.stdout.destroy();
        child.stderr.destroy();
      });
    });
    child.on("close", (code, signal) => {
      timers.forEach(clearTimeout);
      process.off("SIGINT", stop);
      process.off("SIGTERM", stop);
      process.stdin.off("end", onInputEnd);
      for (const { id } of pending.values()) fail(id, -32000, "Upstream server exited");
      pending.clear();
      process.stdin.destroy();
      if (startFailed) resolve(127);
      else resolve(code ?? 128 + (signal ? constants.signals[signal] : 0));
    });
  });
}
