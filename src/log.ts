// stdout is reserved for JSON-RPC, so every diagnostic goes to stderr.
export function log(message: string): void {
  process.stderr.write(`[toolgate] ${message}\n`);
}
