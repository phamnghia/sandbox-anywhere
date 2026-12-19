import type { IsolationDriver, PreflightResult } from "./driver.js";
import { BubblewrapDriver } from "./linux-bwrap.js";
import { SeatbeltDriver } from "./macos-seatbelt.js";
import { UnsafeDirectDriver } from "./unsafe-direct.js";

export * from "./driver.js";
export * from "./env.js";
export * from "./paths.js";
export * from "./network-proxy.js";
export * from "./macos-seatbelt.js";
export * from "./linux-bwrap.js";
export * from "./unsafe-direct.js";

export interface SelectDriverOptions {
  /** Explicitly opt in to running without OS-level isolation. Fail-closed by default. */
  unsafeNoSandbox?: boolean;
  /** Override automatic OS detection (mainly for testing). */
  preferredDriver?: "auto" | "bwrap" | "seatbelt" | "unsafe-direct";
}

export class IsolationPreflightError extends Error {
  readonly preflight: PreflightResult;

  constructor(preflight: PreflightResult) {
    const hint = preflight.fixHint ? `\nFix hint: ${preflight.fixHint}` : "";
    super(
      `OS sandbox preflight failed for driver "${preflight.driver}": ${preflight.reason ?? "unknown error"}${hint}`,
    );
    this.name = "IsolationPreflightError";
    this.preflight = preflight;
  }
}

/**
 * Selects the appropriate OS-native IsolationDriver and executes a mandatory fail-closed preflight check.
 * Throws `IsolationPreflightError` unless `unsafeNoSandbox` is explicitly enabled.
 */
export async function selectIsolationDriver(
  options: SelectDriverOptions = {},
): Promise<IsolationDriver> {
  const preferred = options.preferredDriver ?? "auto";

  if (options.unsafeNoSandbox || preferred === "unsafe-direct") {
    if (!options.unsafeNoSandbox) {
      throw new Error(
        'Driver "unsafe-direct" requires explicit opt-in via unsafeNoSandbox: true (--unsafe-no-sandbox)',
      );
    }
    return new UnsafeDirectDriver();
  }

  let driver: IsolationDriver;
  if (preferred === "seatbelt") {
    driver = new SeatbeltDriver();
  } else if (preferred === "bwrap") {
    driver = new BubblewrapDriver();
  } else if (process.platform === "darwin") {
    driver = new SeatbeltDriver();
  } else if (process.platform === "linux") {
    driver = new BubblewrapDriver();
  } else {
    throw new IsolationPreflightError({
      ok: false,
      driver: "bwrap",
      reason: `Unsupported host platform "${process.platform}" (supported: linux, darwin)`,
      fixHint: "Run sandbox-anywhere on Linux or macOS, or explicitly opt in with --unsafe-no-sandbox for dev only.",
    });
  }

  const result = await driver.preflight();
  if (!result.ok) {
    throw new IsolationPreflightError(result);
  }

  return driver;
}
