import { constants as fsConstants } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { resolveSandboxPath, WORKSPACE_ROOT } from "@sandbox-anywhere/isolation";
import {
  SandboxAnywhereRpcError,
  RPC_ERROR_CODES,
  type EditFileRequest,
  type EditFileResult,
  type FileEntry,
  type ListFilesRequest,
  type ReadFileRequest,
  type ReadFileResult,
  type RemoveFileRequest,
  type ResolvedMount,
  type ResourceLimits,
  type WriteFileRequest,
} from "@sandbox-anywhere/protocol";

export const ARTIFACTS_VIRTUAL_ROOT = "/artifacts";

export interface SandboxFileOpsContext {
  mounts: ResolvedMount[];
  defaultCwd: string;
  stateDir: string;
  limits: ResourceLimits;
}

export function isArtifactVirtualPath(inputPath: string): boolean {
  const trimmed = inputPath.trim();
  const normalized = path.posix.normalize(trimmed);
  return (
    normalized === ARTIFACTS_VIRTUAL_ROOT ||
    normalized.startsWith(ARTIFACTS_VIRTUAL_ROOT + "/")
  );
}

/**
 * Resolves a virtual `/artifacts/...` path into the sandbox's dedicated host-written,
 * sandbox-read-only artifacts directory (`<stateDir>/artifacts`), blocking root overwrites,
 * path traversal, and any symlinks along the path.
 */
export async function resolveArtifactPath(
  artifactsDir: string,
  inputPath: string,
): Promise<{ virtualPath: string; hostPath: string; artifactsRealRoot: string }> {
  const trimmed = inputPath.trim();
  if (!trimmed || !trimmed.startsWith("/")) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      `Artifact path "${inputPath}" must start with "${ARTIFACTS_VIRTUAL_ROOT}/"`,
    );
  }
  let normalizedVirtual = path.posix.normalize(trimmed);
  if (normalizedVirtual.length > 1 && normalizedVirtual.endsWith("/")) {
    normalizedVirtual = normalizedVirtual.slice(0, -1);
  }
  if (normalizedVirtual === ARTIFACTS_VIRTUAL_ROOT) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `Cannot write a file directly over artifacts root "${ARTIFACTS_VIRTUAL_ROOT}"`,
    );
  }
  if (!normalizedVirtual.startsWith(ARTIFACTS_VIRTUAL_ROOT + "/")) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      `Artifact path "${inputPath}" escapes "${ARTIFACTS_VIRTUAL_ROOT}"`,
    );
  }

  const rel = normalizedVirtual.slice(ARTIFACTS_VIRTUAL_ROOT.length + 1);
  const artifactsRealRoot = await fs.realpath(artifactsDir);
  const candidateHostPath = path.resolve(artifactsRealRoot, rel);
  const checkRel = path.relative(artifactsRealRoot, candidateHostPath);
  if (!checkRel || checkRel.startsWith("..") || path.isAbsolute(checkRel)) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      `Artifact path "${inputPath}" escapes artifacts directory`,
    );
  }

  // Verify no existing path segment is a symlink
  let cursor = artifactsRealRoot;
  for (const segment of checkRel.split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, segment);
    try {
      const st = await fs.lstat(cursor);
      if (st.isSymbolicLink()) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
          `Refusing to write through symbolic link "${normalizedVirtual}"`,
        );
      }
    } catch (err) {
      if (err instanceof SandboxAnywhereRpcError) throw err;
      if ((err as NodeJS.ErrnoException).code === "ENOENT") break;
      throw err;
    }
  }

  return { virtualPath: normalizedVirtual, hostPath: candidateHostPath, artifactsRealRoot };
}

export async function sandboxReadFile(
  ctx: SandboxFileOpsContext,
  req: ReadFileRequest,
): Promise<ReadFileResult> {
  const resolved = await resolveSandboxPath(req.path, ctx.mounts, {
    defaultCwd: ctx.defaultCwd,
    stateDir: ctx.stateDir,
    requireWritable: false,
  });

  let fh: fs.FileHandle;
  try {
    fh = await fs.open(
      resolved.hostPath,
      fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "EMLINK") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
        `Refusing to open symbolic link "${resolved.virtualPath}"`,
      );
    }
    if (code === "EISDIR") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Path is a directory, not a file: "${resolved.virtualPath}"`,
      );
    }
    if (code === "ENXIO" || code === "EOPNOTSUPP") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files are supported: "${resolved.virtualPath}"`,
      );
    }
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `File not found: "${resolved.virtualPath}"`,
    );
  }

  let raw: string;
  try {
    const stat = await fh.stat();
    if (stat.isDirectory()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Path is a directory, not a file: "${resolved.virtualPath}"`,
      );
    }
    if (!stat.isFile()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files are supported: "${resolved.virtualPath}"`,
      );
    }
    if (stat.size > ctx.limits.maxFileBytes) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        `File "${resolved.virtualPath}" (${stat.size} bytes) exceeds maxFileBytes (${ctx.limits.maxFileBytes})`,
      );
    }
    raw = await fh.readFile("utf8");
  } finally {
    await fh.close().catch(() => {});
  }
  const lines = raw.split(/\r?\n/);
  const totalLines = lines.length;

  const startLine = Math.max(1, req.startLine ?? 1);
  const endLine = Math.min(totalLines, req.endLine ?? totalLines);

  if (startLine > endLine && totalLines > 0 && raw.length > 0) {
    return {
      path: resolved.virtualPath,
      content: "",
      totalLines,
      startLine,
      endLine: startLine - 1,
      truncated: false,
    };
  }

  const sliced =
    req.startLine !== undefined || req.endLine !== undefined
      ? lines.slice(startLine - 1, endLine).join("\n")
      : raw;

  return {
    path: resolved.virtualPath,
    content: sliced,
    totalLines,
    startLine,
    endLine,
    truncated: startLine > 1 || endLine < totalLines,
  };
}

async function openAndWriteRegularFile(
  hostPath: string,
  virtualPath: string,
  data: Buffer | string,
  encoding?: BufferEncoding,
): Promise<void> {
  // Reject existing special files (FIFO, sockets, device nodes) and symlinks before opening
  try {
    const preStat = await fs.lstat(hostPath);
    if (preStat.isSymbolicLink()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
        `Refusing to write through symbolic link "${virtualPath}"`,
      );
    }
    if (!preStat.isFile()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files can be written: "${virtualPath}"`,
      );
    }
  } catch (err) {
    if (err instanceof SandboxAnywhereRpcError) throw err;
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  let fh: fs.FileHandle;
  try {
    fh = await fs.open(
      hostPath,
      fsConstants.O_WRONLY |
        fsConstants.O_CREAT |
        fsConstants.O_TRUNC |
        fsConstants.O_NOFOLLOW |
        fsConstants.O_NONBLOCK,
      0o644,
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "EMLINK") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
        `Refusing to write through symbolic link "${virtualPath}"`,
      );
    }
    if (code === "ENXIO" || code === "EOPNOTSUPP" || code === "EISDIR") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files can be written: "${virtualPath}"`,
      );
    }
    throw err;
  }

  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files can be written: "${virtualPath}"`,
      );
    }
    if (typeof data === "string") {
      await fh.writeFile(data, encoding ?? "utf8");
    } else {
      await fh.writeFile(data);
    }
  } finally {
    await fh.close().catch(() => {});
  }
}

export async function sandboxWriteBinaryFile(
  ctx: SandboxFileOpsContext,
  virtualPath: string,
  data: Buffer,
  options: { createDirs?: boolean; maxBytes?: number } = {},
): Promise<{ path: string; bytesWritten: number }> {
  const maxBytes = options.maxBytes ?? ctx.limits.maxFileBytes;
  if (data.length > maxBytes) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.LIMIT_EXCEEDED,
      `Content size (${data.length} bytes) exceeds limit (${maxBytes})`,
    );
  }

  const resolved = await resolveSandboxPath(virtualPath, ctx.mounts, {
    defaultCwd: ctx.defaultCwd,
    stateDir: ctx.stateDir,
    requireWritable: true,
    allowFinalSymlink: true,
  });

  if (resolved.isMountRoot) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `Cannot write a file directly over mount root "${resolved.virtualPath}"`,
    );
  }

  if (options.createDirs !== false) {
    await safeMkdirInsideMount(path.dirname(resolved.hostPath), resolved.mount.hostPath);
    // Re-verify after mkdir in case of race/symlink
    await resolveSandboxPath(virtualPath, ctx.mounts, {
      defaultCwd: ctx.defaultCwd,
      stateDir: ctx.stateDir,
      requireWritable: true,
    });
  }

  await openAndWriteRegularFile(resolved.hostPath, resolved.virtualPath, data);
  return { path: resolved.virtualPath, bytesWritten: data.length };
}

export async function sandboxWriteArtifactFile(
  artifactsDir: string,
  virtualPath: string,
  data: Buffer,
  options: { maxBytes?: number } = {},
): Promise<{ path: string; hostPath: string; bytesWritten: number }> {
  if (options.maxBytes !== undefined && data.length > options.maxBytes) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.LIMIT_EXCEEDED,
      `Artifact size (${data.length} bytes) exceeds limit (${options.maxBytes})`,
    );
  }

  const resolved = await resolveArtifactPath(artifactsDir, virtualPath);
  await safeMkdirInsideMount(path.dirname(resolved.hostPath), resolved.artifactsRealRoot);
  // Re-verify after mkdir
  const rechecked = await resolveArtifactPath(artifactsDir, virtualPath);
  await openAndWriteRegularFile(rechecked.hostPath, rechecked.virtualPath, data);
  return {
    path: rechecked.virtualPath,
    hostPath: rechecked.hostPath,
    bytesWritten: data.length,
  };
}

export async function sandboxWriteFile(
  ctx: SandboxFileOpsContext,
  req: WriteFileRequest,
): Promise<{ path: string; bytesWritten: number }> {
  const byteLength = Buffer.byteLength(req.content, "utf8");
  if (byteLength > ctx.limits.maxFileBytes) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.LIMIT_EXCEEDED,
      `Content size (${byteLength} bytes) exceeds maxFileBytes (${ctx.limits.maxFileBytes})`,
    );
  }

  const resolved = await resolveSandboxPath(req.path, ctx.mounts, {
    defaultCwd: ctx.defaultCwd,
    stateDir: ctx.stateDir,
    requireWritable: true,
    allowFinalSymlink: true,
  });

  if (resolved.isMountRoot) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `Cannot write a file directly over mount root "${resolved.virtualPath}"`,
    );
  }

  if (req.createDirs !== false) {
    await safeMkdirInsideMount(path.dirname(resolved.hostPath), resolved.mount.hostPath);
    // Re-verify after mkdir in case of race/symlink
    await resolveSandboxPath(req.path, ctx.mounts, {
      defaultCwd: ctx.defaultCwd,
      stateDir: ctx.stateDir,
      requireWritable: true,
    });
  }

  await openAndWriteRegularFile(resolved.hostPath, resolved.virtualPath, req.content, "utf8");
  return { path: resolved.virtualPath, bytesWritten: byteLength };
}

export async function sandboxEditFile(
  ctx: SandboxFileOpsContext,
  req: EditFileRequest,
): Promise<EditFileResult> {
  const resolved = await resolveSandboxPath(req.path, ctx.mounts, {
    defaultCwd: ctx.defaultCwd,
    stateDir: ctx.stateDir,
    requireWritable: true,
    allowFinalSymlink: true,
  });

  let readFh: fs.FileHandle;
  try {
    readFh = await fs.open(
      resolved.hostPath,
      fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "EMLINK") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
        `Refusing to edit symbolic link "${resolved.virtualPath}"`,
      );
    }
    if (code === "ENXIO" || code === "EOPNOTSUPP" || code === "EISDIR") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files can be edited: "${resolved.virtualPath}"`,
      );
    }
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `File not found: "${resolved.virtualPath}"`,
    );
  }

  let existing: string;
  try {
    const stat = await readFh.stat();
    if (!stat.isFile()) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Only regular files can be edited: "${resolved.virtualPath}"`,
      );
    }
    if (stat.size > ctx.limits.maxFileBytes) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        `File "${resolved.virtualPath}" exceeds maxFileBytes (${ctx.limits.maxFileBytes})`,
      );
    }
    existing = await readFh.readFile("utf8");
  } finally {
    await readFh.close().catch(() => {});
  }

  if (!existing.includes(req.oldText)) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.INVALID_PARAMS,
      `Target text not found in "${resolved.virtualPath}"`,
    );
  }

  let updated: string;
  let replacements: number;

  if (req.replaceAll) {
    const parts = existing.split(req.oldText);
    replacements = parts.length - 1;
    updated = parts.join(req.newText);
  } else {
    const idx = existing.indexOf(req.oldText);
    const secondIdx = existing.indexOf(req.oldText, idx + req.oldText.length);
    if (secondIdx !== -1) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Target text appears multiple times in "${resolved.virtualPath}". Provide more context or set replaceAll: true.`,
      );
    }
    replacements = 1;
    updated =
      existing.slice(0, idx) + req.newText + existing.slice(idx + req.oldText.length);
  }

  const newByteLength = Buffer.byteLength(updated, "utf8");
  if (newByteLength > ctx.limits.maxFileBytes) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.LIMIT_EXCEEDED,
      `Edited file size (${newByteLength} bytes) exceeds maxFileBytes (${ctx.limits.maxFileBytes})`,
    );
  }

  let writeFh: fs.FileHandle;
  try {
    writeFh = await fs.open(
      resolved.hostPath,
      fsConstants.O_WRONLY | fsConstants.O_TRUNC | fsConstants.O_NOFOLLOW,
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "EMLINK") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
        `Refusing to write through symbolic link "${resolved.virtualPath}"`,
      );
    }
    throw err;
  }

  try {
    await writeFh.writeFile(updated, "utf8");
  } finally {
    await writeFh.close().catch(() => {});
  }
  return { path: resolved.virtualPath, replacements };
}

export async function sandboxListFiles(
  ctx: SandboxFileOpsContext,
  req: ListFilesRequest,
): Promise<{ path: string; entries: FileEntry[] }> {
  const maxEntries = req.maxEntries ?? 500;
  const rawPath = (req.path ?? WORKSPACE_ROOT).trim();
  const normalized = rawPath.startsWith("/")
    ? path.posix.normalize(rawPath)
    : path.posix.normalize(path.posix.join(ctx.defaultCwd, rawPath));
  const trimmed =
    normalized.length > 1 && normalized.endsWith("/") ? normalized.slice(0, -1) : normalized;

  if (trimmed === WORKSPACE_ROOT || trimmed === "/") {
    const rootEntries: FileEntry[] = ctx.mounts.map((m) => ({
      name: m.alias,
      path: m.virtualPath,
      isDirectory: true,
      mode: m.mode,
    }));
    if (!req.recursive) {
      return { path: WORKSPACE_ROOT, entries: rootEntries };
    }
    const all: FileEntry[] = [...rootEntries];
    for (const mount of ctx.mounts) {
      if (all.length >= maxEntries) break;
      await walkDir(mount.hostPath, mount.virtualPath, mount.hostPath, all, maxEntries, true);
    }
    return { path: WORKSPACE_ROOT, entries: all };
  }

  const resolved = await resolveSandboxPath(trimmed, ctx.mounts, {
    defaultCwd: ctx.defaultCwd,
    stateDir: ctx.stateDir,
    requireWritable: false,
  });

  const entries: FileEntry[] = [];
  await walkDir(
    resolved.hostPath,
    resolved.virtualPath,
    resolved.mount.hostPath,
    entries,
    maxEntries,
    Boolean(req.recursive),
  );

  return { path: resolved.virtualPath, entries };
}

async function walkDir(
  hostDir: string,
  virtualDir: string,
  mountRealRoot: string,
  out: FileEntry[],
  maxEntries: number,
  recursive: boolean,
): Promise<void> {
  const dirEntries = await fs.readdir(hostDir, { withFileTypes: true });
  dirEntries.sort((a, b) => a.name.localeCompare(b.name));

  for (const dirent of dirEntries) {
    if (out.length >= maxEntries) return;
    const childHost = path.join(hostDir, dirent.name);
    const childVirtual = `${virtualDir}/${dirent.name}`;

    // Skip symlinks pointing outside the mount root
    if (dirent.isSymbolicLink()) {
      try {
        const realTarget = await fs.realpath(childHost);
        if (
          realTarget !== mountRealRoot &&
          !realTarget.startsWith(mountRealRoot + path.sep)
        ) {
          continue;
        }
      } catch {
        continue;
      }
    }

    let isDirectory = dirent.isDirectory();
    let size: number | undefined;
    try {
      const st = await fs.stat(childHost);
      isDirectory = st.isDirectory();
      if (!isDirectory) size = st.size;
    } catch {
      continue;
    }

    out.push({
      name: dirent.name,
      path: childVirtual,
      isDirectory,
      ...(size !== undefined ? { size } : {}),
    });

    if (recursive && isDirectory && !dirent.isSymbolicLink() && out.length < maxEntries) {
      await walkDir(childHost, childVirtual, mountRealRoot, out, maxEntries, true);
    }
  }
}

export async function sandboxRemoveFile(
  ctx: SandboxFileOpsContext,
  req: RemoveFileRequest,
): Promise<{ path: string; removed: true }> {
  const resolved = await resolveSandboxPath(req.path, ctx.mounts, {
    defaultCwd: ctx.defaultCwd,
    stateDir: ctx.stateDir,
    requireWritable: true,
    allowFinalSymlink: true,
  });

  if (resolved.isMountRoot) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.POLICY_DENIED,
      `Refusing to remove mount root directory "${resolved.virtualPath}"`,
    );
  }

  await fs.rm(resolved.hostPath, {
    recursive: Boolean(req.recursive),
    force: false,
  });

  return { path: resolved.virtualPath, removed: true };
}

/**
 * Creates missing parent directories one segment at a time while checking `lstat` on every
 * segment to prevent symlink traversal races during directory creation.
 */
async function safeMkdirInsideMount(targetDir: string, mountRealRoot: string): Promise<void> {
  const rel = path.relative(mountRealRoot, targetDir);
  if (!rel || rel === ".") return;
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new SandboxAnywhereRpcError(
      RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
      "Target parent directory escapes mount root",
    );
  }

  let cursor = mountRealRoot;
  for (const segment of rel.split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, segment);
    try {
      const st = await fs.lstat(cursor);
      if (st.isSymbolicLink()) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.PATH_OUTSIDE_SANDBOX,
          `Refusing to traverse symbolic link directory "${segment}" during write`,
        );
      }
      if (!st.isDirectory()) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.INVALID_PARAMS,
          `Parent path component "${segment}" is not a directory`,
        );
      }
    } catch (err) {
      if (err instanceof SandboxAnywhereRpcError) throw err;
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        await fs.mkdir(cursor);
      } else {
        throw err;
      }
    }
  }
}
