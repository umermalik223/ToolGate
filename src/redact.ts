export interface RedactResult<T> {
  value: T;
  count: number;
}

// A prefix must not sit mid-word ("task-..."), but may follow an escape such as \n.
const START = String.raw`(?<!(?<!\\)[A-Za-z0-9])`;

function prefixed(body: string): RegExp {
  return new RegExp(START + body, "g");
}

// Order matters: whole blocks first, and sk-ant- before the broader sk-.
const RULES: ReadonlyArray<readonly [kind: string, pattern: RegExp]> = [
  // An unterminated block (truncated output) is masked to the end of the string.
  ["PRIVATE_KEY", /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|$)/g],
  ["ANTHROPIC", prefixed(String.raw`sk-ant-[A-Za-z0-9_-]{10,}`)],
  ["OPENAI", prefixed(String.raw`sk-[A-Za-z0-9_-]{20,}`)],
  ["STRIPE", prefixed(String.raw`(?:(?:sk|rk|pk)_(?:live|test)|whsec)_[A-Za-z0-9]{10,}`)],
  ["GITHUB", prefixed(String.raw`(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`)],
  ["AWS", prefixed(String.raw`(?:AKIA|ASIA)[A-Z0-9]{16}`)],
  // Always matches once "eyJ" is seen, which avoids quadratic backtracking.
  ["JWT", /eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){0,4}/g],
  ["BEARER", /(?<=\bBearer[ \t]{1,8})[A-Za-z0-9._~+/=-]{16,}/gi],
];

export function redact<T>(input: T): RedactResult<T> {
  let count = 0;

  const text = (source: string): string =>
    RULES.reduce(
      (current, [kind, pattern]) =>
        current.replace(pattern, (match) => {
          // A JWT has at least two dots; other "eyJ" text is left alone.
          if (kind === "JWT" && match.split(".").length < 3) return match;
          count++;
          return `[REDACTED:${kind}]`;
        }),
      source,
    );

  const walk = (value: unknown): unknown => {
    if (typeof value === "string") return text(value);
    if (Array.isArray(value)) return value.map(walk);
    if (value === null || typeof value !== "object") return value;
    const prototype: unknown = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return value;

    const entries = new Map<string, unknown>();
    for (const [key, child] of Object.entries(value)) {
      const base = text(key);
      let safeKey = base;
      // Two different secret keys can mask to the same label; keep both entries.
      for (let n = 2; entries.has(safeKey); n++) safeKey = `${base}#${n}`;
      entries.set(safeKey, walk(child));
    }
    return Object.fromEntries(entries);
  };

  return { value: walk(input) as T, count };
}
