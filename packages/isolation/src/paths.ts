import fs from "node:fs/promises";
import path from "node:path";
import {
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  type MountSpec,
  type ResolvedMount,
} from "@sandbox-anywhere/protocol";

export const WORKSPACE_ROOT = "/workspace";

export function isPathInside(candidate: string, root: string): boolean {
  const normalizedRoot = root.endsWith(path.sep) ? root.slice(0, -1) : root;
  return (
    candidate === normalizedRoot ||
    candidate.startsWith(normalizedRoot + path.sep)
  );
}

/**
 * Verifies that a host path (after resolving symlinks) is contained within at least one allowed root.
 */
export async function assertHostPathWithinRoots(
  hostPath: string,
  allowedRoots: string[],
): Promise<string> {
  const realHost = await fs.realpath(path.resolve(hostPath));
  const realRoots = await Promise.all(
    allowedRoots.map((root) => fs.realpath(path.resolve(root))),
  );

  const allowed = realRoots.some((root) => isPathInside(realHost, root));
  if (!allowed) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.POLICY_DENIED,
      `Host path "${hostPath}" is outside the node's allowed roots`,
    );
  }
  return realHost;
}

/**
 * Resolves and validates mount specifications, optionally creating a symlink workspace directory
 * (used on macOS Seatbelt and unsafe-direct mode where per-process mount namespaces do not exist).
 */
export async function resolveHostMounts(
  mounts: MountSpec[],
  stateDir: string,
  options: { useSymlinkWorkspace: boolean; allowedRoots?: string[] },
): Promise<ResolvedMount[]> {
  if (mounts.length === 0) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      "At least one mount directory is required",
    );
  }

  const seenAliases = new Set<string>();
  const resolved: ResolvedMount[] = [];
  const workspaceDir = path.join(stateDir, "workspace");

  if (options.useSymlinkWorkspace) {
    await fs.mkdir(workspaceDir, { recursive: true, mode: 0o700 });
  }

  for (const mount of mounts) {
    if (seenAliases.has(mount.alias)) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Duplicate mount alias "${mount.alias}"`,
      );
    }
    seenAliases.add(mount.alias);

    const absoluteInput = path.resolve(mount.hostPath);
    let realHostPath: string;
    try {
      realHostPath = await fs.realpath(absoluteInput);
    } catch {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Mount host path does not exist: "${mount.hostPath}"`,
      );
    }

    const stat = await fs.stat(realHostPath);
    if (!stat.isDirectory()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Mount host path must be a directory: "${mount.hostPath}"`,
      );
    }

    if (options.allowedRoots && options.allowedRoots.length > 0) {
      await assertHostPathWithinRoots(realHostPath, options.allowedRoots);
    }

    const virtualPath = `${WORKSPACE_ROOT}/${mount.alias}`;
    let sandboxPath = virtualPath;

    if (options.useSymlinkWorkspace) {
      const linkPath = path.join(workspaceDir, mount.alias);
      await fs.rm(linkPath, { force: true });
      await fs.symlink(realHostPath, linkPath, "dir");
      sandboxPath = linkPath;
    }

    resolved.push({
      hostPath: realHostPath,
      alias: mount.alias,
      mode: mount.mode,
      virtualPath,
      sandboxPath,
    });
  }

  return resolved;
}

export interface ResolvedSandboxPath {
  mount: ResolvedMount;
  /** Canonical virtual path (e.g. `/workspace/repo/src/index.ts`). */
  virtualPath: string;
  /** Safe absolute path on the host filesystem (strictly inside `mount.hostPath`). */
  hostPath: string;
  /** Path passed to sandboxed processes (`sandboxPath` + relative suffix). */
  sandboxPath: string;
  /** Whether this refers to the mount root itself. */
  isMountRoot: boolean;
}

/**
 * Resolves a virtual or relative path inside the sandbox to a verified host path,
 * enforcing mount boundaries, symlink escape prevention, and read-only mount protection.
 */
export async function resolveSandboxPath(
  inputPath: string,
  mounts: ResolvedMount[],
  options: {
    defaultCwd: string;
    stateDir?: string;
    requireWritable?: boolean;
    /** Allow the final component to be a symlink when unlinking the symlink itself (`remove_file`). */
    allowFinalSymlink?: boolean;
  },
): Promise<ResolvedSandboxPath> {
  const trimmed = inputPath.trim();
  if (!trimmed) {
    throw new SandboxAnywhereRpcError(RPC_ERROR_CODES.INVALID_PARAMS, "Path cannot be empty");
  }

  let normalizedVirtual: string;

  // Normalize macOS sandboxPath or direct hostPath inputs back to /workspace/<alias>/...
  const matchedByHostOrSandbox = matchDirectMountPath(trimmed, mounts);
  if (matchedByHostOrSandbox) {
    normalizedVirtual = matchedByHostOrSandbox;
  } else if (trimmed.startsWith("/")) {
    normalizedVirtual = path.posix.normalize(trimmed);
  } else {
    normalizedVirtual = path.posix.normalize(path.posix.join(options.defaultCwd, trimmed));
  }

  // Strip trailing slash unless root
  if (normalizedVirtual.length > 1 && normalizedVirtual.endsWith("/")) {
    normalizedVirtual = normalizedVirtual.slice(0, -1);
  }

  const mount = mounts.find(
    (m) =>
      normalizedVirtual === m.virtualPath ||
      normalizedVirtual.startsWith(m.virtualPath + "/"),
  );

  if (!mount) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      `Path "${inputPath}" (resolved: "${normalizedVirtual}") is outside all mounted sandbox workspaces`,
    );
  }

  if (options.requireWritable && mount.mode !== "rw") {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.READ_ONLY_MOUNT,
      `Mount "${mount.virtualPath}" is read-only`,
    );
  }

  const rel =
    normalizedVirtual === mount.virtualPath
      ? ""
      : normalizedVirtual.slice(mount.virtualPath.length + 1);

  const candidateHostPath = rel ? path.resolve(mount.hostPath, rel) : mount.hostPath;

  if (!isPathInside(candidateHostPath, mount.hostPath)) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      `Path "${inputPath}" escapes mount root "${mount.virtualPath}"`,
    );
  }

  // Symlink escape protection: walk every path component with lstat (blocks dangling symlinks & escapes)
  await assertNoSymlinkEscape(candidateHostPath, mount.hostPath, inputPath, {
    rejectFinalSymlink: Boolean(options.requireWritable && !options.allowFinalSymlink),
  });

  const sandboxPath = rel ? path.join(mount.sandboxPath, rel) : mount.sandboxPath;

  return {
    mount,
    virtualPath: normalizedVirtual,
    hostPath: candidateHostPath,
    sandboxPath,
    isMountRoot: rel === "",
  };
}

function matchDirectMountPath(input: string, mounts: ResolvedMount[]): string | null {
  if (!input.startsWith("/")) return null;
  const normalized = path.posix.normalize(input);
  for (const mount of mounts) {
    if (normalized === mount.sandboxPath || normalized.startsWith(mount.sandboxPath + "/")) {
      const suffix = normalized.slice(mount.sandboxPath.length);
      return mount.virtualPath + suffix;
    }
    if (normalized === mount.hostPath || normalized.startsWith(mount.hostPath + "/")) {
      const suffix = normalized.slice(mount.hostPath.length);
      return mount.virtualPath + suffix;
    }
  }
  return null;
}

async function assertNoSymlinkEscape(
  candidateHostPath: string,
  mountRealRoot: string,
  originalInput: string,
  options: { rejectFinalSymlink?: boolean } = {},
): Promise<void> {
  const rel = path.relative(mountRealRoot, candidateHostPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      `Path "${originalInput}" escapes mount root`,
    );
  }
  if (!rel) return;

  const segments = rel.split(path.sep).filter(Boolean);
  let cursor = mountRealRoot;

  for (let i = 0; i < segments.length; i++) {
    cursor = path.join(cursor, segments[i]!);
    const isFinal = i === segments.length - 1;

    let lstat;
    try {
      lstat = await fs.lstat(cursor);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        // Component does not exist yet; all existing ancestors have already been verified.
        return;
      }
      throw err;
    }

    if (lstat.isSymbolicLink()) {
      if (isFinal && options.rejectFinalSymlink) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
          `Refusing to write or modify through symbolic link "${originalInput}"`,
        );
      }

      let realTarget: string;
      try {
        realTarget = await fs.realpath(cursor);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ENOENT" || code === "ELOOP") {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
            `Dangling or cyclic symbolic link rejected for path "${originalInput}"`,
          );
        }
        throw err;
      }

      if (!isPathInside(realTarget, mountRealRoot)) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
          `Symlink escape detected for path "${originalInput}"`,
        );
      }
    }
  }
}

/**
 * Resolves a requested cwd string into the actual cwd to pass to the spawned process.
 * Allows `/workspace` (virtual root) or any mounted directory / subdirectory.
 */
export async function resolveExecCwd(
  requestedCwd: string | undefined,
  mounts: ResolvedMount[],
  options: {
    defaultCwd: string;
    workspaceDirOnHost: string;
    useSymlinkWorkspace: boolean;
  },
): Promise<{ virtualCwd: string; processCwd: string }> {
  const target = (requestedCwd ?? options.defaultCwd).trim();
  const normalized = target.startsWith("/")
    ? path.posix.normalize(target)
    : path.posix.normalize(path.posix.join(options.defaultCwd, target));

  const trimmed =
    normalized.length > 1 && normalized.endsWith("/") ? normalized.slice(0, -1) : normalized;

  if (trimmed === WORKSPACE_ROOT) {
    return {
      virtualCwd: WORKSPACE_ROOT,
      processCwd: options.useSymlinkWorkspace ? options.workspaceDirOnHost : WORKSPACE_ROOT,
    };
  }

  const resolved = await resolveSandboxPath(trimmed, mounts, {
    defaultCwd: options.defaultCwd,
    requireWritable: false,
  });

  // Verify cwd exists and is a directory
  try {
    const stat = await fs.stat(resolved.hostPath);
    if (!stat.isDirectory()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Working directory "${resolved.virtualPath}" is not a directory`,
      );
    }
  } catch (err) {
    if (err instanceof SandboxAnywhereRpcError) throw err;
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `Working directory "${resolved.virtualPath}" does not exist`,
    );
  }

  return {
    virtualCwd: resolved.virtualPath,
    processCwd: resolved.sandboxPath,
  };
}
