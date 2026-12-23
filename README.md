# toolgate

A local firewall for MCP servers: allow, deny or pause each tool call before it reaches the server.

## Before and after

```diff
   "command": "npx",
-  "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/you/project"]
+  "args": ["-y", "mcp-toolgate", "--config", "/Users/you/toolgate/toolgate.config.json", "--",
+           "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/you/project"]
```

## Quickstart

Requires Node 22 or later.

```sh
mkdir -p ~/toolgate && cd ~/toolgate
npx -y mcp-toolgate init --preset filesystem   # or github, postgres, stripe
```

Change your MCP client config as shown above, using absolute paths, then restart the client. Keep `toolgate.config.json` outside any folder the agent can write to.

See what happened, from the folder that holds your config:

```sh
npx -y mcp-toolgate audit --tail 20
```

The npm package is `mcp-toolgate`; the command it installs is `toolgate`. The unscoped `toolgate` package on npm is a different project.

On Windows, start an upstream `npx` server with `"--", "cmd", "/c", "npx", ...`.

## Commands

| Command | What it does |
| --- | --- |
| `toolgate init [--preset <name>]` | Writes `./toolgate.config.json`. Never overwrites. Without a preset, denies everything. |
| `toolgate [--config <path>] -- <cmd> [args]` | Runs the proxy in front of a stdio MCP server. |
| `toolgate audit [--tail <n>]` | Prints recent audit entries (default 20). |

## `toolgate.config.json`

```json
{
  "version": 1,
  "defaultAction": "dryRun",
  "allow": ["read_*", "list_*", "get_*"],
  "deny": ["delete_*", "drop_*"],
  "dryRun": ["write_*"],
  "redact": true,
  "auditPath": ".toolgate/audit.jsonl"
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `version` | required | Must be `1`. |
| `defaultAction` | `"dryRun"` | `allow`, `deny` or `dryRun` for tools nothing else matches. |
| `allow` | `[]` | Tool name globs to forward. `*` and `?` are supported. |
| `deny` | `[]` | Globs to block and hide from `tools/list`. |
| `dryRun` | `[]` | Globs to answer without running. |
| `redact` | `true` | Mask recognized secrets in `tools/call` responses. |
| `auditPath` | `".toolgate/audit.jsonl"` | A relative path is resolved against the config file's folder. |

The first match wins, in this order:

1. `deny`
2. `dryRun`
3. `allow`
4. Built-in destructive names (`delete_*`, `drop_*`, `destroy_*`, `refund_*`, `remove_*`, `update_*`, `write_*`), which get `dryRun`
5. `defaultAction`

Matching is case-sensitive, except for the built-in names. An `allow` glob overrides the built-in check, so avoid `"*"`.

A dry run returns a normal result saying the tool did not run. There is no approve button: change the policy and restart to let a call through.

If no `--config` is given and `./toolgate.config.json` does not exist, the default action is `deny`.

## Security model

- **Fail-closed.** An invalid or unreadable config stops startup before the server is launched. Unknown keys are errors. If an allowed call cannot be audited, it is not run. JSON-RPC batches are refused.
- **SHA-256 audit hashes.** The audit log stores a hash of each call's arguments, never the arguments. Someone with the log could still confirm a guess at short, predictable values.
- **Local-only.** toolgate runs on your machine, makes no network requests and sends no telemetry. `npx` and the upstream server may use the network.

### What it does not do

- It is not a sandbox. The upstream server runs with your permissions and environment variables.
- It decides by tool name, not by arguments. It cannot tell a `SELECT` from a `DROP` inside `query`.
- It redacts only `tools/call` responses, using patterns. Resources, prompts, notifications and server `stderr` pass through unchanged.
- It only speaks stdio.

Use least-privilege credentials as your real boundary.

## Development

```sh
npm ci
npm run typecheck
npm test
```

## Releasing

1. Publish the first version by hand: `npm login`, `npm run build`, `npm publish --access public`.
2. In the package settings on npmjs.com, add a GitHub Actions trusted publisher for your repository with workflow `release.yml`, and allow `npm publish`.
3. Within 2 days, run `npm version patch`, then `git push --follow-tags`.

## License

MIT
