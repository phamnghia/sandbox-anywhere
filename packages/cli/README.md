# `@sandbox-anywhere/cli`

Standalone CLI for [Sandbox Anywhere](https://github.com/phamnghia/sandbox-anywhere).
Provides both `sbaw` and `sandbox-anywhere` commands.

## Install

Requires [Bun](https://bun.sh/) (`>= 1.1.0`).

```bash
bun install -g @sandbox-anywhere/cli
```

Or run without installing:

```bash
bunx @sandbox-anywhere/cli doctor
```

## Quick Start

```bash
# Check OS isolation (Linux bwrap / macOS Seatbelt)
sbaw doctor

# Share via free community Relay (default: https://relay.sandbox-anywhere.com)
sbaw share --mount ./repo:/workspace/repo:rw

# Share directly on localhost (no Relay)
sbaw share --direct --mount ./repo:/workspace/repo:rw

# Share publicly via Cloudflare Quick Tunnel (requires cloudflared)
sbaw share --tunnel --mount ./repo:/workspace/repo:rw

# Register a persistent daemon node
sbaw daemon --allow-root ~/projects
```

Both `sbaw` and `sandbox-anywhere` invoke the exact same CLI.
