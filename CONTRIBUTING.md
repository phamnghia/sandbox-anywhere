# Contributing to Sandbox Anywhere

Thanks for helping improve Sandbox Anywhere!

## Repository Layout

| Package | Path | Role |
|---|---|---|
| `@sandbox-anywhere/protocol` | `packages/protocol` | Shared types, Zod schemas, JSON-RPC frames, `--mount` parser |
| `@sandbox-anywhere/mcp` | `packages/mcp` | Shared MCP Streamable HTTP handler (12 tools) & Bearer auth helpers |
| `@sandbox-anywhere/isolation` | `packages/isolation` | Linux `bwrap`, macOS `Seatbelt`, and anti-SSRF domain proxy |
| `@sandbox-anywhere/host-agent` | `packages/host-agent` | `sbaw` CLI, `DirectShareServer`, tunnel providers, guardrails, redaction |
| `@sandbox-anywhere/relay` | `packages/relay` | Embeddable/standalone Hono + Bun Relay hub & SQLite store |
| `@sandbox-anywhere/sdk` | `packages/sdk` | TypeScript client (`SandboxAnywhereClient`, `RemoteSandbox`) |

## Local Setup

1. Install [Bun](https://bun.sh/).
2. On Linux, install `bubblewrap` (`bwrap`). On macOS, built-in `sandbox-exec` is used.
3. Install dependencies and verify isolation:

```bash
bun install
bun run agent doctor
```

## Development Workflow

1. Branch from `main` using a descriptive prefix:
   - `feat/<short-name>`
   - `fix/<short-name>`
   - `docs/<short-name>`
   - `refactor/<short-name>`
   - `test/<short-name>`
   - `chore/<short-name>`
2. Follow [Conventional Commits](https://www.conventionalcommits.org/) with a package scope when applicable:
   - `feat(host-agent): add --tunnel cloudflare provider`
   - `fix(isolation): block dangling symlink write escape`
   - `docs: sync direct mode CLI flags`
3. Before opening a Pull Request, make sure checks pass:

```bash
bun run typecheck
bun test
```

4. Keep PRs focused and small. Changes to isolation, proxy, auth, or redaction **must** include regression tests.

## Releasing

Maintainers cut releases using SemVer tags (`v0.1.0`, `v0.1.1`, ...). Pushing a `v*` tag triggers `.github/workflows/release.yml` to cross-compile binaries, compute `SHA256SUMS.txt`, and publish a GitHub Release with auto-generated notes.

## Security Issues

Never open a public issue for security vulnerabilities. Follow [SECURITY.md](./SECURITY.md).
