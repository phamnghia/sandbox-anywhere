import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import {
  LocalNetworkProxy,
  resolveSandboxPath,
  type IsolationDriver,
  type PreparedSandboxHandle,
} from "@sandbox-anywhere/isolation";
import {
  RPC_ERROR_CODES,
  SandboxAnywhereRpcError,
  type BrowserContentFormat,
  type BrowserContentRequest,
  type BrowserContentResult,
  type BrowserScreenshotData,
  type BrowserScreenshotFormat,
  type BrowserScreenshotRequest,
  type BrowserScreenshotResult,
  type BrowserScriptLogEntry,
  type BrowserScriptRequest,
  type BrowserScriptResult,
  type BrowserSwitchModeRequest,
  type BrowserSwitchModeResult,
  type BrowserTabInfo,
  type BrowserTabsRequest,
  type BrowserTabsResult,
  type ResolvedMount,
  type ResourceLimits,
} from "@sandbox-anywhere/protocol";
import {
  assertBrowserUrlAllowed,
  assertBrowserWriteAllowed,
  findBrowserExecutable,
  type ResolvedBrowserPolicy,
} from "./policy.js";
import { BROWSER_SCRIPT_RUNNER_SOURCE } from "./runner-source.js";
import { CdpClient, resolveCdpWsUrl } from "./cdp-client.js";
import {
  isArtifactVirtualPath,
  resolveArtifactPath,
  sandboxWriteArtifactFile,
  sandboxWriteBinaryFile,
} from "../file-ops.js";
import type { AuditLogger } from "../guardrails.js";
import { runStatelessExec } from "../process-manager.js";
import type { SecretRedactor } from "../redaction.js";

const MAX_TAB_LOGS = 200;
const MAX_POLL_REQUESTS_PER_SCRIPT = 2000;

interface OwnedTab {
  tabId: string;
  targetId: string;
  sessionId: string;
  url: string;
  title: string;
  consoleLogs: Array<{ level: string; text: string; timestamp: string }>;
  networkErrors: Array<{ url: string; status?: number; errorText?: string; timestamp: string }>;
  refs: Map<string, string>;
}

interface ActiveScriptRun {
  token: string;
  tabId: string;
  actionsCount: number;
  pollCount: number;
  screenshots: BrowserScreenshotData[];
  completed?: {
    ok: boolean;
    result: unknown;
    error?: string;
    logs: BrowserScriptLogEntry[];
  };
  deadlineMs: number;
}

export interface BrowserControllerOptions {
  sandboxId: string;
  policy: ResolvedBrowserPolicy;
  driver: IsolationDriver;
  getHandle: () => PreparedSandboxHandle;
  mounts: ResolvedMount[];
  defaultCwd: string;
  limits: ResourceLimits;
  redactor: SecretRedactor;
  audit: AuditLogger;
}

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function truncateUtf8(
  raw: string,
  offset: number,
  limit: number,
): { content: string; offset: number; nextOffset: number; truncated: boolean } {
  const buf = Buffer.from(raw, "utf8");
  const safeOffset = Math.min(Math.max(0, offset), buf.length);
  const end = Math.min(buf.length, safeOffset + Math.max(1, limit));
  const slice = buf.subarray(safeOffset, end).toString("utf8");
  return {
    content: slice,
    offset: safeOffset,
    nextOffset: end,
    truncated: end < buf.length,
  };
}

function normalizeTargetSelector(target: string, tab: OwnedTab): string {
  const trimmed = target.trim();
  const refKey = trimmed.startsWith("@") ? trimmed.slice(1) : trimmed;
  if (tab.refs.has(refKey)) {
    return tab.refs.get(refKey)!;
  }
  return trimmed;
}

async function readJsonBody(
  req: http.IncomingMessage,
  maxBytes = 2 * 1024 * 1024,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("Broker request payload too large");
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

export class BrowserController {
  private readonly opts: BrowserControllerOptions;
  private sandboxId: string;
  private mounts: ResolvedMount[];
  private defaultCwd: string;

  private cdp: CdpClient | null = null;
  private browserProcess: ChildProcess | null = null;
  private browserProxy: LocalNetworkProxy | null = null;
  private userDataDir: string | null = null;
  private downloadDir: string | null = null;
  private readonly tabs = new Map<string, OwnedTab>();
  private activeTabId: string | null = null;
  private tabSeq = 1;
  private currentHeadless = true;
  private initPromise: Promise<void> | null = null;
  private closed = false;

  private brokerServer: http.Server | null = null;
  private brokerSocketDir: string | null = null;
  private brokerEndpoint:
    | { type: "tcp"; url: string; port: number }
    | { type: "unix"; url: string; hostPath: string; sandboxPath: string }
    | null = null;
  private activeRun: ActiveScriptRun | null = null;

  constructor(opts: BrowserControllerOptions) {
    this.opts = opts;
    this.sandboxId = opts.sandboxId;
    this.mounts = opts.mounts;
    this.defaultCwd = opts.defaultCwd;
  }

  setSandboxId(newSandboxId: string): void {
    this.sandboxId = newSandboxId;
  }

  setResolvedContext(ctx: { mounts: ResolvedMount[]; defaultCwd: string }): void {
    this.mounts = ctx.mounts;
    this.defaultCwd = ctx.defaultCwd;
  }

  isHeadless(): boolean {
    return this.currentHeadless;
  }

  getBrokerEndpoint() {
    return this.brokerEndpoint;
  }

  async startBroker(): Promise<{
    extraAllowedLoopbackPorts?: number[];
    extraUnixSockets?: Array<{ hostPath: string; sandboxPath: string }>;
  }> {
    if (!this.opts.policy.enabled || this.brokerServer) return {};

    const server = http.createServer((req, res) => {
      void this.handleBrokerHttpRequest(req, res);
    });

    if (this.opts.driver.name === "bwrap") {
      const sockDir = await fs.mkdtemp(
        path.join(os.tmpdir(), `sbaw-bbroker-${this.sandboxId.slice(0, 12)}-`),
      );
      await fs.chmod(sockDir, 0o700);
      const hostSockPath = path.join(sockDir, "browser-broker.sock");
      const sandboxSockPath = "/run/sandbox-anywhere/browser-broker.sock";
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(hostSockPath, () => {
          server.removeListener("error", reject);
          resolve();
        });
      });
      this.brokerSocketDir = sockDir;
      this.brokerServer = server;
      this.brokerEndpoint = {
        type: "unix",
        url: "http://browser-broker.local",
        hostPath: hostSockPath,
        sandboxPath: sandboxSockPath,
      };
      return {
        extraUnixSockets: [{ hostPath: hostSockPath, sandboxPath: sandboxSockPath }],
      };
    }

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.removeListener("error", reject);
        resolve();
      });
    });
    const addr = server.address() as AddressInfo;
    this.brokerServer = server;
    this.brokerEndpoint = {
      type: "tcp",
      url: `http://127.0.0.1:${addr.port}`,
      port: addr.port,
    };
    return {
      extraAllowedLoopbackPorts: [addr.port],
    };
  }

  private async ensureInitialized(): Promise<CdpClient> {
    if (this.closed) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.SANDBOX_NOT_FOUND,
        "Browser controller is closed",
      );
    }
    if (!this.opts.policy.enabled) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        "Browser tools are disabled for this sandbox (enable with --browser isolated|cdp)",
      );
    }
    if (this.cdp && !this.cdp.isClosed()) {
      return this.cdp;
    }
    if (!this.initPromise) {
      this.initPromise = this.initialize().finally(() => {
        this.initPromise = null;
      });
    }
    await this.initPromise;
    if (!this.cdp || this.cdp.isClosed()) {
      throw new Error("Browser failed to initialize CDP connection");
    }
    return this.cdp;
  }

  private async initialize(): Promise<void> {
    let cdpWsUrl: string;

    if (this.opts.policy.mode === "cdp") {
      cdpWsUrl = await resolveCdpWsUrl(this.opts.policy.cdpUrl!);
      this.opts.audit.log(this.sandboxId, "browser.connect", {
        mode: "cdp",
      });
    } else {
      // If a previous isolated browser process is still lingering after a WS drop, stop it cleanly before relaunching
      if (this.browserProcess) {
        await this.stopBrowserProcessOnly();
      }
      const exe = findBrowserExecutable(this.opts.policy.executablePath);
      if (!this.userDataDir) {
        const rawDir = await fs.mkdtemp(
          path.join(os.tmpdir(), `sandbox-anywhere-browser-${this.sandboxId.slice(0, 12)}-`),
        );
        await fs.chmod(rawDir, 0o700);
        this.userDataDir = rawDir;
        this.downloadDir = path.join(rawDir, "downloads");
        await fs.mkdir(this.downloadDir, { recursive: true, mode: 0o700 });
      }

      let ep: { type: "tcp"; host: string; port: number } | { type: "unix"; path: string };
      if (this.browserProxy && this.browserProxy.getEndpoint()) {
        ep = this.browserProxy.getEndpoint()!;
      } else {
        const proxy = new LocalNetworkProxy({
          allowedDomains: this.opts.policy.allowedDomains,
          allowedLoopbackPorts: this.opts.policy.allowLocalhostPorts,
          onDecision: (entry) => {
            if (!entry.allowed) {
              this.opts.audit.log(this.sandboxId, "browser.proxy_blocked", {
                host: entry.host,
                port: entry.port,
                reason: entry.reason,
              });
            }
          },
        });
        ep = await proxy.start();
        if (ep.type !== "tcp") {
          await proxy.stop();
          throw new Error("Expected TCP proxy endpoint for isolated browser");
        }
        this.browserProxy = proxy;
      }
      if (ep.type !== "tcp") {
        throw new Error("Expected TCP proxy endpoint for isolated browser");
      }

      const args = [
        `--user-data-dir=${this.userDataDir}`,
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        `--proxy-server=http://${ep.host}:${ep.port}`,
        "--proxy-bypass-list=<-loopback>",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-quic",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        `--window-size=${this.opts.policy.viewportWidth},${this.opts.policy.viewportHeight}`,
      ];
      if (this.currentHeadless) {
        args.push("--headless=new", "--disable-gpu");
      }
      if (
        process.platform === "linux" &&
        typeof process.getuid === "function" &&
        process.getuid() === 0
      ) {
        args.push("--no-sandbox");
      }
      args.push("about:blank");

      const child = spawn(exe, args, {
        stdio: ["ignore", "ignore", "pipe"],
        detached: true,
      });
      this.browserProcess = child;

      cdpWsUrl = await new Promise<string>((resolve, reject) => {
        let stderrBuf = "";
        let settled = false;
        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          reject(
            new Error(
              `Timed out waiting for Chrome DevTools endpoint. stderr: ${stderrBuf.slice(-500)}`,
            ),
          );
        }, 15_000);

        child.stderr?.on("data", (chunk: Buffer) => {
          stderrBuf += chunk.toString("utf8");
          const match = stderrBuf.match(/DevTools listening on (ws:\/\/\S+)/);
          if (match?.[1] && !settled) {
            settled = true;
            clearTimeout(timer);
            resolve(match[1]);
          }
        });

        child.once("error", (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        });

        child.once("exit", (code, signal) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(
            new Error(
              `Browser exited unexpectedly before CDP was ready (code=${code}, signal=${signal}). ${stderrBuf.slice(-500)}`,
            ),
          );
        });
      });

      this.opts.audit.log(this.sandboxId, "browser.launch", {
        mode: "isolated",
        headless: this.currentHeadless,
      });
    }

    const client = await CdpClient.connect(cdpWsUrl);
    this.cdp = client;

    client.on("Runtime.consoleAPICalled", (msg) => {
      if (!msg.sessionId) return;
      const tab = this.findTabBySession(msg.sessionId);
      if (!tab) return;
      const args = Array.isArray(msg.params?.args) ? msg.params!.args : [];
      const text = args
        .map((a) => {
          const item = a as { value?: unknown; description?: string; type?: string };
          if (item.value !== undefined) return String(item.value);
          if (item.description) return item.description;
          return item.type ?? "";
        })
        .join(" ");
      tab.consoleLogs.push({
        level: String(msg.params?.type ?? "log"),
        text: this.opts.redactor.redactText(text.slice(0, 2000)),
        timestamp: new Date().toISOString(),
      });
      if (tab.consoleLogs.length > MAX_TAB_LOGS) {
        tab.consoleLogs.splice(0, tab.consoleLogs.length - MAX_TAB_LOGS);
      }
    });

    client.on("Network.responseReceived", (msg) => {
      if (!msg.sessionId) return;
      const tab = this.findTabBySession(msg.sessionId);
      if (!tab) return;
      const resp = msg.params?.response as { url?: string; status?: number } | undefined;
      if (resp && typeof resp.status === "number" && resp.status >= 400) {
        tab.networkErrors.push({
          url: this.opts.redactor.redactText(String(resp.url ?? "")),
          status: resp.status,
          timestamp: new Date().toISOString(),
        });
        if (tab.networkErrors.length > MAX_TAB_LOGS) {
          tab.networkErrors.splice(0, tab.networkErrors.length - MAX_TAB_LOGS);
        }
      }
    });

    client.on("Network.loadingFailed", (msg) => {
      if (!msg.sessionId) return;
      const tab = this.findTabBySession(msg.sessionId);
      if (!tab) return;
      tab.networkErrors.push({
        url: "",
        errorText: String(msg.params?.errorText ?? "loading failed"),
        timestamp: new Date().toISOString(),
      });
      if (tab.networkErrors.length > MAX_TAB_LOGS) {
        tab.networkErrors.splice(0, tab.networkErrors.length - MAX_TAB_LOGS);
      }
    });

    client.on("Target.targetDestroyed", (msg) => {
      const targetId = String(msg.params?.targetId ?? "");
      for (const [id, tab] of this.tabs) {
        if (tab.targetId === targetId) {
          this.tabs.delete(id);
          if (this.activeTabId === id) {
            this.activeTabId = this.tabs.keys().next().value ?? null;
          }
          break;
        }
      }
    });

    if (this.opts.policy.mode === "isolated" && this.downloadDir) {
      await client
        .send("Browser.setDownloadBehavior", {
          behavior: "allow",
          downloadPath: this.downloadDir,
        })
        .catch(() => {});
    }
  }

  private findTabBySession(sessionId: string): OwnedTab | undefined {
    for (const tab of this.tabs.values()) {
      if (tab.sessionId === sessionId) return tab;
    }
    return undefined;
  }

  private toTabInfo(tab: OwnedTab): BrowserTabInfo {
    return {
      tabId: tab.tabId,
      url: tab.url,
      title: tab.title,
      isActive: tab.tabId === this.activeTabId,
    };
  }

  private async refreshTabMeta(tab: OwnedTab): Promise<void> {
    const cdp = await this.ensureInitialized();
    try {
      const res = await cdp.send<{ result?: { value?: { url?: string; title?: string } } }>(
        "Runtime.evaluate",
        {
          expression: "({ url: location.href, title: document.title })",
          returnByValue: true,
        },
        tab.sessionId,
        5_000,
      );
      if (res.result?.value) {
        tab.url = String(res.result.value.url ?? tab.url);
        tab.title = String(res.result.value.title ?? tab.title);
      }
    } catch {
      // ignore if tab is mid-navigation
    }
  }

  private async createTab(initialUrl?: string): Promise<OwnedTab> {
    if (this.tabs.size >= this.opts.policy.maxTabs) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        `Maximum sandbox browser tabs (${this.opts.policy.maxTabs}) reached`,
      );
    }
    if (initialUrl) {
      assertBrowserUrlAllowed(initialUrl, this.opts.policy);
    }
    const cdp = await this.ensureInitialized();
    const { targetId } = await cdp.send<{ targetId: string }>("Target.createTarget", {
      url: "about:blank",
    });
    const { sessionId } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", {
      targetId,
      flatten: true,
    });

    await Promise.all([
      cdp.send("Page.enable", {}, sessionId),
      cdp.send("Runtime.enable", {}, sessionId),
      cdp.send("DOM.enable", {}, sessionId),
      cdp.send("Network.enable", {}, sessionId).catch(() => {}),
    ]);

    const tabId = `tab_${this.tabSeq++}`;
    const tab: OwnedTab = {
      tabId,
      targetId,
      sessionId,
      url: "about:blank",
      title: "",
      consoleLogs: [],
      networkErrors: [],
      refs: new Map(),
    };
    this.tabs.set(tabId, tab);
    this.activeTabId = tabId;

    if (initialUrl) {
      await this.navigateTab(tab, initialUrl);
    }

    return tab;
  }

  private async getOrCreateTab(tabId?: string): Promise<OwnedTab> {
    if (tabId) {
      const tab = this.tabs.get(tabId);
      if (!tab) {
        throw new SandboxAnywhereRpcError(
          RPC_ERROR_CODES.INVALID_PARAMS,
          `Browser tab "${tabId}" not found or not owned by this sandbox`,
        );
      }
      return tab;
    }
    if (this.activeTabId && this.tabs.has(this.activeTabId)) {
      return this.tabs.get(this.activeTabId)!;
    }
    const first = this.tabs.values().next().value;
    if (first) {
      this.activeTabId = first.tabId;
      return first;
    }
    return this.createTab();
  }

  private async closeTab(tabId: string): Promise<boolean> {
    const tab = this.tabs.get(tabId);
    if (!tab) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        `Browser tab "${tabId}" not found or not owned by this sandbox`,
      );
    }
    this.tabs.delete(tabId);
    if (this.activeTabId === tabId) {
      this.activeTabId = this.tabs.keys().next().value ?? null;
    }
    if (this.cdp && !this.cdp.isClosed()) {
      await this.cdp.send("Target.closeTarget", { targetId: tab.targetId }).catch(() => {});
    }
    return true;
  }

  private async navigateTab(
    tab: OwnedTab,
    url: string,
    options?: { waitUntil?: "load" | "domcontentloaded"; timeoutMs?: number },
  ): Promise<{ tabId: string; url: string; title: string }> {
    const parsed = assertBrowserUrlAllowed(url, this.opts.policy);
    const cdp = await this.ensureInitialized();
    const waitUntil = options?.waitUntil ?? "load";
    const timeoutMs = Math.min(options?.timeoutMs ?? 30_000, this.opts.policy.maxTimeoutMs);

    const eventName =
      waitUntil === "domcontentloaded" ? "Page.domContentEventFired" : "Page.loadEventFired";

    const loadPromise = new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        off();
        resolve();
      }, timeoutMs);
      const off = cdp.on(eventName, (msg) => {
        if (msg.sessionId !== tab.sessionId) return;
        clearTimeout(timer);
        off();
        resolve();
      });
    });

    const nav = await cdp.send<{ errorText?: string }>(
      "Page.navigate",
      { url: parsed.toString() },
      tab.sessionId,
      timeoutMs,
    );
    if (nav.errorText) {
      throw new Error(`Navigation failed: ${nav.errorText}`);
    }

    await loadPromise;
    await this.refreshTabMeta(tab);
    tab.refs.clear();

    // Re-check final URL after server-side or client-side redirects
    if (tab.url && tab.url !== "about:blank") {
      try {
        assertBrowserUrlAllowed(tab.url, this.opts.policy);
      } catch (err) {
        await cdp
          .send("Page.navigate", { url: "about:blank" }, tab.sessionId, 5_000)
          .catch(() => {});
        tab.url = "about:blank";
        tab.title = "";
        throw err;
      }
    }

    this.opts.audit.log(this.sandboxId, "browser.navigate", {
      tabId: tab.tabId,
      url: tab.url,
    });

    return { tabId: tab.tabId, url: tab.url, title: tab.title };
  }

  private async evalInPage<T = unknown>(
    tab: OwnedTab,
    expression: string,
    awaitPromise = true,
    timeoutMs = 15_000,
  ): Promise<T> {
    const cdp = await this.ensureInitialized();
    const res = await cdp.send<{
      result?: { type?: string; value?: T; description?: string };
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>(
      "Runtime.evaluate",
      {
        expression,
        returnByValue: true,
        awaitPromise,
      },
      tab.sessionId,
      timeoutMs,
    );
    if (res.exceptionDetails) {
      const detail =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        "Script evaluation error";
      throw new Error(detail);
    }
    return res.result?.value as T;
  }

  async handleTabs(req: BrowserTabsRequest): Promise<BrowserTabsResult> {
    await this.ensureInitialized();

    if (req.action === "list") {
      await Promise.all(Array.from(this.tabs.values()).map((t) => this.refreshTabMeta(t)));
      return {
        action: "list",
        tabs: Array.from(this.tabs.values()).map((t) => this.toTabInfo(t)),
      };
    }

    if (req.action === "new") {
      const tab = await this.createTab(req.url);
      return {
        action: "new",
        tab: this.toTabInfo(tab),
        tabs: Array.from(this.tabs.values()).map((t) => this.toTabInfo(t)),
      };
    }

    if (!req.tabId) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.INVALID_PARAMS,
        'browser_tabs with action="close" requires tabId',
      );
    }
    await this.closeTab(req.tabId);
    return {
      action: "close",
      closed: true,
      tabs: Array.from(this.tabs.values()).map((t) => this.toTabInfo(t)),
    };
  }

  async handleContent(req: BrowserContentRequest): Promise<BrowserContentResult> {
    const tab = await this.getOrCreateTab(req.tabId);
    await this.refreshTabMeta(tab);
    const format: BrowserContentFormat = req.format ?? "snapshot";
    const maxNodes = req.maxNodes ?? 250;
    const offset = req.offset ?? 0;
    const limit = Math.min(
      req.limit ?? this.opts.policy.maxContentBytes,
      this.opts.policy.maxContentBytes,
    );

    let rawContent = "";

    if (format === "snapshot") {
      const expr = `(() => {
        const root = ${req.selector ? `document.querySelector(${JSON.stringify(req.selector)})` : "document.body"} || document.documentElement;
        if (!root) return { text: "", refs: {} };
        const interactiveTags = new Set(["A", "BUTTON", "INPUT", "SELECT", "TEXTAREA", "SUMMARY"]);
        const refs = {};
        let seq = 1;
        let nodes = 0;
        const lines = [];
        const maxNodes = ${maxNodes};
        const isVisible = (el) => {
          const st = getComputedStyle(el);
          if (st.display === "none" || st.visibility === "hidden" || Number(st.opacity) === 0) return false;
          const r = el.getBoundingClientRect();
          return r.width > 0 || r.height > 0 || interactiveTags.has(el.tagName);
        };
        const walk = (el, depth) => {
          if (nodes >= maxNodes || !el || el.nodeType !== 1) return;
          const tag = el.tagName;
          if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "SVG") return;
          if (!isVisible(el)) return;
          const role = el.getAttribute("role") || "";
          const isInteractive = interactiveTags.has(tag) || role === "button" || role === "link" || role === "textbox" || role === "checkbox" || role === "radio" || el.hasAttribute("onclick") || el.getAttribute("tabindex") === "0";
          const isHeading = /^H[1-6]$/.test(tag);
          let directText = "";
          for (const ch of el.childNodes) {
            if (ch.nodeType === 3) {
              const t = (ch.textContent || "").replace(/\\s+/g, " ").trim();
              if (t) directText += (directText ? " " : "") + t;
            }
          }
          if (isInteractive || isHeading || directText) {
            nodes++;
            const indent = "  ".repeat(Math.min(depth, 6));
            let label = directText;
            if (isInteractive) {
              const ref = "e" + (seq++);
              el.setAttribute("data-sbaw-ref", ref);
              refs[ref] = '[data-sbaw-ref="' + ref + '"]';
              const parts = [indent + "[" + ref + "] " + tag.toLowerCase()];
              if (role) parts.push("role=" + role);
              const type = el.getAttribute("type");
              if (type) parts.push("type=" + type);
              const placeholder = el.getAttribute("placeholder");
              const ariaLabel = el.getAttribute("aria-label");
              const name = el.getAttribute("name");
              if (name) parts.push("name=" + JSON.stringify(name));
              if (ariaLabel) parts.push("label=" + JSON.stringify(ariaLabel));
              else if (placeholder) parts.push("placeholder=" + JSON.stringify(placeholder));
              if (tag === "A" && el.getAttribute("href")) parts.push("href=" + JSON.stringify(el.getAttribute("href")));
              if (tag === "INPUT" && type === "password") {
                if (el.value) parts.push('value="[REDACTED]"');
              } else if ((tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") && el.value) {
                parts.push("value=" + JSON.stringify(String(el.value).slice(0, 80)));
              }
              if (label) parts.push(JSON.stringify(label.slice(0, 120)));
              lines.push(parts.join(" "));
            } else {
              lines.push(indent + tag.toLowerCase() + ": " + label.slice(0, 200));
            }
          }
          for (const child of el.children) {
            walk(child, isInteractive || isHeading ? depth + 1 : depth);
            if (nodes >= maxNodes) break;
          }
        };
        walk(root, 0);
        return { text: lines.join("\\n"), refs };
      })()`;
      const result = await this.evalInPage<{ text: string; refs: Record<string, string> }>(
        tab,
        expr,
      );
      tab.refs = new Map(Object.entries(result?.refs ?? {}));
      rawContent = result?.text ?? "";
    } else if (format === "text") {
      const expr = `(() => {
        const el = ${req.selector ? `document.querySelector(${JSON.stringify(req.selector)})` : "document.body"};
        if (!el) return "";
        return (el.innerText || el.textContent || "").replace(/\\r/g, "").replace(/[ \\t]+/g, " ").replace(/\\n{3,}/g, "\\n\\n").trim();
      })()`;
      rawContent = (await this.evalInPage<string>(tab, expr)) ?? "";
    } else if (format === "markdown") {
      const expr = `(() => {
        const root = ${req.selector ? `document.querySelector(${JSON.stringify(req.selector)})` : "document.body"};
        if (!root) return "";
        const out = [];
        const walk = (node) => {
          if (!node) return;
          if (node.nodeType === 3) {
            const t = (node.textContent || "").replace(/\\s+/g, " ");
            if (t.trim()) out.push(t);
            return;
          }
          if (node.nodeType !== 1) return;
          const tag = node.tagName;
          if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "SVG") return;
          if (/^H[1-6]$/.test(tag)) {
            out.push("\\n\\n" + "#".repeat(Number(tag[1])) + " ");
            for (const c of node.childNodes) walk(c);
            out.push("\\n\\n");
            return;
          }
          if (tag === "P" || tag === "DIV" || tag === "SECTION" || tag === "ARTICLE") {
            for (const c of node.childNodes) walk(c);
            out.push("\\n\\n");
            return;
          }
          if (tag === "BR") { out.push("\\n"); return; }
          if (tag === "LI") {
            out.push("\\n- ");
            for (const c of node.childNodes) walk(c);
            return;
          }
          if (tag === "A" && node.getAttribute("href")) {
            const text = (node.innerText || "").trim();
            const href = node.getAttribute("href");
            if (text) { out.push("[" + text + "](" + href + ")"); return; }
          }
          if (tag === "CODE" && node.parentElement && node.parentElement.tagName !== "PRE") {
            out.push("\`" + (node.textContent || "") + "\`");
            return;
          }
          if (tag === "PRE") {
            out.push("\\n\`\`\`\\n" + (node.textContent || "").trim() + "\\n\`\`\`\\n\\n");
            return;
          }
          for (const c of node.childNodes) walk(c);
        };
        walk(root);
        return out.join("").replace(/[ \\t]+\\n/g, "\\n").replace(/\\n{3,}/g, "\\n\\n").trim();
      })()`;
      rawContent = (await this.evalInPage<string>(tab, expr)) ?? "";
    } else {
      const expr = `(() => {
        const el = ${req.selector ? `document.querySelector(${JSON.stringify(req.selector)})` : "document.documentElement"};
        return el ? el.outerHTML : "";
      })()`;
      rawContent = (await this.evalInPage<string>(tab, expr)) ?? "";
    }

    const redacted = this.opts.redactor.redactText(rawContent);
    const sliced = truncateUtf8(redacted, offset, limit);

    this.opts.audit.log(this.sandboxId, "browser.content", {
      tabId: tab.tabId,
      format,
      url: tab.url,
      truncated: sliced.truncated,
    });

    return {
      tabId: tab.tabId,
      url: tab.url,
      title: tab.title,
      format,
      ...sliced,
    };
  }

  async handleScreenshot(req: BrowserScreenshotRequest): Promise<BrowserScreenshotResult> {
    const tab = await this.getOrCreateTab(req.tabId);
    await this.refreshTabMeta(tab);
    const screenshot = await this.captureTabScreenshot(tab, req);
    return {
      tabId: tab.tabId,
      url: tab.url,
      title: tab.title,
      screenshot,
    };
  }

  private async captureTabScreenshot(
    tab: OwnedTab,
    req: BrowserScreenshotRequest,
  ): Promise<BrowserScreenshotData> {
    const handle = this.opts.getHandle();
    const artifactsDir = handle.artifactsDir ?? path.join(handle.stateDir, "artifacts");
    const saveTo = req.saveTo?.trim();
    const saveToArtifact = Boolean(saveTo && isArtifactVirtualPath(saveTo));
    if (saveTo) {
      if (saveToArtifact) {
        await resolveArtifactPath(artifactsDir, saveTo);
      } else {
        const precheck = await resolveSandboxPath(saveTo, this.mounts, {
          defaultCwd: this.defaultCwd,
          stateDir: handle.stateDir,
          requireWritable: true,
        });
        if (precheck.isMountRoot) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.INVALID_PARAMS,
            `Cannot write a file directly over mount root "${precheck.virtualPath}"`,
          );
        }
      }
    }

    const cdp = await this.ensureInitialized();
    const format: BrowserScreenshotFormat = req.format ?? "jpeg";
    const quality = format === "jpeg" ? Math.min(100, Math.max(10, req.quality ?? 80)) : undefined;

    let clip: { x: number; y: number; width: number; height: number; scale: number } | undefined;
    if (req.selector) {
      const sel = normalizeTargetSelector(req.selector, tab);
      const rect = await this.evalInPage<{
        x: number;
        y: number;
        width: number;
        height: number;
      } | null>(
        tab,
        `(() => {
          const el = document.querySelector(${JSON.stringify(sel)});
          if (!el) return null;
          el.scrollIntoView({ block: "center" });
          const r = el.getBoundingClientRect();
          return { x: r.x + window.scrollX, y: r.y + window.scrollY, width: r.width, height: r.height };
        })()`,
      );
      if (!rect || rect.width <= 0 || rect.height <= 0) {
        throw new Error(`Selector "${req.selector}" not found or has zero size`);
      }
      clip = { ...rect, scale: 1 };
    }

    const params: Record<string, unknown> = { format };
    if (quality !== undefined) params.quality = quality;
    if (clip) params.clip = clip;
    if (req.fullPage && !clip) params.captureBeyondViewport = true;

    const { data } = await cdp.send<{ data: string }>(
      "Page.captureScreenshot",
      params,
      tab.sessionId,
      20_000,
    );
    const buf = Buffer.from(data, "base64");
    if (buf.length > this.opts.policy.maxScreenshotBytes) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        `Screenshot size (${buf.length} bytes) exceeds limit (${this.opts.policy.maxScreenshotBytes} bytes). Try jpeg format or smaller viewport.`,
      );
    }

    let savedPath: string | undefined;
    if (saveTo) {
      if (saveToArtifact) {
        const written = await sandboxWriteArtifactFile(artifactsDir, saveTo, buf, {
          maxBytes: this.opts.policy.maxScreenshotBytes,
        });
        savedPath = written.path;
      } else {
        const written = await sandboxWriteBinaryFile(
          {
            mounts: this.mounts,
            defaultCwd: this.defaultCwd,
            stateDir: handle.stateDir,
            limits: this.opts.limits,
          },
          saveTo,
          buf,
          { createDirs: true, maxBytes: this.opts.policy.maxScreenshotBytes },
        );
        savedPath = written.path;
      }
    }

    const dims = await this.evalInPage<{ width?: number; height?: number }>(
      tab,
      "({ width: window.innerWidth, height: window.innerHeight })",
    ).catch(() => ({ width: undefined, height: undefined }));

    const name = req.name?.trim() || `screenshot-${Date.now()}`;
    const mimeType = format === "png" ? "image/png" : "image/jpeg";

    this.opts.audit.log(this.sandboxId, "browser.screenshot", {
      tabId: tab.tabId,
      name,
      mimeType,
      bytes: buf.length,
      url: tab.url,
      ...(savedPath ? { savedPath } : {}),
    });

    return {
      name,
      mimeType,
      base64: data,
      bytes: buf.length,
      width: clip ? Math.round(clip.width) : dims.width,
      height: clip ? Math.round(clip.height) : dims.height,
      ...(savedPath ? { savedPath } : {}),
    };
  }

  private async handleBrokerHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const sendJson = (status: number, body: unknown) => {
      const text = JSON.stringify(body);
      res.writeHead(status, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(text),
      });
      res.end(text);
    };

    const run = this.activeRun;
    const authHeader = req.headers.authorization ?? "";
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    const token = match?.[1]?.trim() ?? "";

    if (!run || !token || !safeEqual(token, run.token)) {
      sendJson(401, { error: "Unauthorized browser broker token" });
      return;
    }

    if (Date.now() > run.deadlineMs) {
      sendJson(408, { error: "Browser script timed out" });
      return;
    }

    try {
      const body = await readJsonBody(req);
      if (req.url === "/complete" && req.method === "POST") {
        run.completed = {
          ok: Boolean(body.ok),
          result: body.result ?? null,
          ...(typeof body.error === "string" ? { error: body.error } : {}),
          logs: Array.isArray(body.logs)
            ? body.logs.map((entry) => {
                const e = entry as { level?: string; text?: string };
                const level =
                  e.level === "warn" || e.level === "error" ? e.level : "log";
                return {
                  level,
                  text: this.opts.redactor.redactText(String(e.text ?? "")),
                };
              })
            : [],
        };
        sendJson(200, { ok: true });
        return;
      }

      if (req.url === "/action" && req.method === "POST") {
        const action = String(body.action ?? "");
        const args = (body.args ?? {}) as Record<string, unknown>;
        if (action === "page.pollUrl") {
          run.pollCount++;
          if (run.pollCount > MAX_POLL_REQUESTS_PER_SCRIPT) {
            sendJson(429, {
              error: `Maximum URL polls per script (${MAX_POLL_REQUESTS_PER_SCRIPT}) exceeded`,
            });
            return;
          }
        } else {
          run.actionsCount++;
          if (run.actionsCount > this.opts.policy.maxActionsPerScript) {
            sendJson(429, {
              error: `Maximum actions per script (${this.opts.policy.maxActionsPerScript}) exceeded`,
            });
            return;
          }
        }
        const result = await this.executeBrokerAction(run, action, args);
        sendJson(200, { result });
        return;
      }

      sendJson(404, { error: "Not found" });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      sendJson(400, { error: this.opts.redactor.redactText(message) });
    }
  }

  private async executeBrokerAction(
    run: ActiveScriptRun,
    action: string,
    args: Record<string, unknown>,
  ): Promise<unknown> {
    const tabId = typeof args.tabId === "string" && args.tabId ? args.tabId : run.tabId;

    switch (action) {
      case "browser.tabs": {
        await Promise.all(Array.from(this.tabs.values()).map((t) => this.refreshTabMeta(t)));
        return Array.from(this.tabs.values()).map((t) => this.toTabInfo(t));
      }
      case "browser.newPage": {
        const url = typeof args.url === "string" ? args.url : undefined;
        const tab = await this.createTab(url);
        run.tabId = tab.tabId;
        return this.toTabInfo(tab);
      }
      case "browser.closePage": {
        await this.closeTab(tabId);
        return { closed: true };
      }
      case "page.goto": {
        const tab = await this.getOrCreateTab(tabId);
        run.tabId = tab.tabId;
        return this.navigateTab(tab, String(args.url ?? ""), {
          waitUntil: args.waitUntil === "domcontentloaded" ? "domcontentloaded" : "load",
          timeoutMs: typeof args.timeoutMs === "number" ? args.timeoutMs : undefined,
        });
      }
      case "page.reload": {
        const tab = await this.getOrCreateTab(tabId);
        await this.refreshTabMeta(tab);
        if (tab.url && tab.url !== "about:blank") {
          assertBrowserUrlAllowed(tab.url, this.opts.policy);
        }
        const cdp = await this.ensureInitialized();
        await cdp.send("Page.reload", {}, tab.sessionId);
        await new Promise((r) => setTimeout(r, 300));
        await this.refreshTabMeta(tab);
        tab.refs.clear();
        return { tabId: tab.tabId, url: tab.url, title: tab.title };
      }
      case "page.back":
      case "page.forward": {
        const tab = await this.getOrCreateTab(tabId);
        await this.evalInPage(
          tab,
          action === "page.back" ? "history.back()" : "history.forward()",
        );
        await new Promise((r) => setTimeout(r, 300));
        await this.refreshTabMeta(tab);
        if (tab.url && tab.url !== "about:blank") {
          assertBrowserUrlAllowed(tab.url, this.opts.policy);
        }
        tab.refs.clear();
        return { tabId: tab.tabId, url: tab.url, title: tab.title };
      }
      case "page.url":
      case "page.pollUrl": {
        const tab = await this.getOrCreateTab(tabId);
        await this.refreshTabMeta(tab);
        return tab.url;
      }
      case "page.title": {
        const tab = await this.getOrCreateTab(tabId);
        await this.refreshTabMeta(tab);
        return tab.title;
      }
      case "page.waitForTimeout": {
        const remaining = Math.max(0, run.deadlineMs - Date.now());
        const ms = Math.min(Math.max(0, Number(args.ms ?? 0)), remaining, 30_000);
        await new Promise((r) => setTimeout(r, ms));
        return true;
      }
      case "page.waitForSelector": {
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.selector ?? ""), tab);
        const state = String(args.state ?? "visible");
        const timeoutMs = Math.min(
          Number(args.timeoutMs ?? 10_000),
          Math.max(100, run.deadlineMs - Date.now()),
        );
        const end = Date.now() + timeoutMs;
        while (Date.now() < end) {
          const matched = await this.evalInPage<boolean>(
            tab,
            `(() => {
              const el = document.querySelector(${JSON.stringify(sel)});
              if (${JSON.stringify(state)} === "detached") return !el;
              if (${JSON.stringify(state)} === "attached") return Boolean(el);
              if (!el) return ${JSON.stringify(state)} === "hidden";
              const st = getComputedStyle(el);
              const vis = st.display !== "none" && st.visibility !== "hidden" && Number(st.opacity) !== 0;
              return ${JSON.stringify(state)} === "hidden" ? !vis : vis;
            })()`,
          );
          if (matched) return true;
          await new Promise((r) => setTimeout(r, 150));
        }
        throw new Error(`Timed out waiting for selector "${args.selector}" (${state})`);
      }
      case "page.waitForURL": {
        const tab = await this.getOrCreateTab(tabId);
        if (args.isRegex) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.INVALID_PARAMS,
            "Regex matching in host page.waitForURL is disabled to prevent ReDoS; evaluate RegExp inside the sandbox runner or pass a plain string pattern",
          );
        }
        const pattern = String(args.pattern ?? "");
        const timeoutMs = Math.min(
          Number(args.timeoutMs ?? 10_000),
          Math.max(100, run.deadlineMs - Date.now()),
        );
        const end = Date.now() + timeoutMs;
        while (Date.now() < end) {
          await this.refreshTabMeta(tab);
          if (tab.url.includes(pattern)) {
            return tab.url;
          }
          await new Promise((r) => setTimeout(r, 150));
        }
        throw new Error(
          `Timed out waiting for URL matching "${pattern}" (current: ${tab.url})`,
        );
      }
      case "page.waitForLoadState": {
        const tab = await this.getOrCreateTab(tabId);
        const state = String(args.state ?? "load");
        const timeoutMs = Math.min(
          Number(args.timeoutMs ?? 15_000),
          Math.max(100, run.deadlineMs - Date.now()),
        );
        const end = Date.now() + timeoutMs;
        while (Date.now() < end) {
          const ready = await this.evalInPage<string>(tab, "document.readyState");
          if (
            state === "domcontentloaded" &&
            (ready === "interactive" || ready === "complete")
          ) {
            return true;
          }
          if (ready === "complete") return true;
          await new Promise((r) => setTimeout(r, 150));
        }
        return false;
      }
      case "page.snapshot": {
        const res = await this.handleContent({
          tabId,
          format: "snapshot",
          selector: typeof args.selector === "string" ? args.selector : undefined,
          maxNodes: typeof args.maxNodes === "number" ? args.maxNodes : undefined,
        });
        return res.content;
      }
      case "page.text": {
        const res = await this.handleContent({
          tabId,
          format: "text",
          selector: typeof args.selector === "string" ? args.selector : undefined,
        });
        return res.content;
      }
      case "page.markdown": {
        const res = await this.handleContent({
          tabId,
          format: "markdown",
          selector: typeof args.selector === "string" ? args.selector : undefined,
        });
        return res.content;
      }
      case "page.html": {
        const res = await this.handleContent({
          tabId,
          format: "html",
          selector: typeof args.selector === "string" ? args.selector : undefined,
        });
        return res.content;
      }
      case "page.attribute": {
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.selector ?? ""), tab);
        const name = String(args.name ?? "");
        const val = await this.evalInPage<string | null>(
          tab,
          `document.querySelector(${JSON.stringify(sel)})?.getAttribute(${JSON.stringify(name)}) ?? null`,
        );
        return typeof val === "string" ? this.opts.redactor.redactText(val) : null;
      }
      case "page.consoleLogs": {
        const tab = await this.getOrCreateTab(tabId);
        return this.opts.redactor.redactValue(tab.consoleLogs);
      }
      case "page.networkErrors": {
        const tab = await this.getOrCreateTab(tabId);
        return this.opts.redactor.redactValue(tab.networkErrors);
      }
      case "page.screenshot": {
        if (run.screenshots.length >= this.opts.policy.maxScreenshotsPerScript) {
          throw new SandboxAnywhereRpcError(
            RPC_ERROR_CODES.LIMIT_EXCEEDED,
            `Maximum screenshots per script (${this.opts.policy.maxScreenshotsPerScript}) reached`,
          );
        }
        const tab = await this.getOrCreateTab(tabId);
        const shot = await this.captureTabScreenshot(tab, {
          tabId,
          selector: typeof args.selector === "string" ? args.selector : undefined,
          fullPage: Boolean(args.fullPage),
          format: args.format === "png" ? "png" : args.format === "jpeg" ? "jpeg" : undefined,
          quality: typeof args.quality === "number" ? args.quality : undefined,
          name: typeof args.name === "string" ? args.name : undefined,
          saveTo: typeof args.saveTo === "string" ? args.saveTo : undefined,
        });
        run.screenshots.push(shot);
        return {
          name: shot.name,
          mimeType: shot.mimeType,
          bytes: shot.bytes,
          width: shot.width,
          height: shot.height,
          ...(shot.savedPath ? { savedPath: shot.savedPath } : {}),
        };
      }
      case "page.click": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        await this.evalInPage(
          tab,
          `(() => {
            const el = document.querySelector(${JSON.stringify(sel)});
            if (!el) throw new Error("Element not found: " + ${JSON.stringify(String(args.target ?? ""))});
            el.scrollIntoView({ block: "center" });
            el.click();
            if (${Boolean(args.doubleClick)}) el.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
          })()`,
        );
        await new Promise((r) => setTimeout(r, 150));
        await this.refreshTabMeta(tab);
        if (tab.url && tab.url !== "about:blank") {
          assertBrowserUrlAllowed(tab.url, this.opts.policy);
        }
        return true;
      }
      case "page.fill": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        const value = String(args.value ?? "");
        const info = await this.evalInPage<{ isPassword: boolean }>(
          tab,
          `(() => {
            const el = document.querySelector(${JSON.stringify(sel)});
            if (!el) throw new Error("Element not found: " + ${JSON.stringify(String(args.target ?? ""))});
            el.focus();
            const isPassword = el.tagName === "INPUT" && String(el.type).toLowerCase() === "password";
            const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
            if (setter) setter.call(el, ${JSON.stringify(value)});
            else el.value = ${JSON.stringify(value)};
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
            return { isPassword };
          })()`,
        );
        this.opts.audit.log(this.sandboxId, "browser.fill", {
          tabId: tab.tabId,
          target: String(args.target ?? ""),
          value: info?.isPassword ? "[REDACTED:PASSWORD]" : value,
        });
        return true;
      }
      case "page.type": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        const text = String(args.text ?? "");
        await this.evalInPage(
          tab,
          `(() => {
            const el = document.querySelector(${JSON.stringify(sel)});
            if (!el) throw new Error("Element not found: " + ${JSON.stringify(String(args.target ?? ""))});
            el.focus();
          })()`,
        );
        const cdp = await this.ensureInitialized();
        await cdp.send("Input.insertText", { text }, tab.sessionId);
        return true;
      }
      case "page.press": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        if (typeof args.target === "string" && args.target) {
          const sel = normalizeTargetSelector(args.target, tab);
          await this.evalInPage(
            tab,
            `document.querySelector(${JSON.stringify(sel)})?.focus()`,
          );
        }
        const key = String(args.key ?? "");
        const cdp = await this.ensureInitialized();
        await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key }, tab.sessionId);
        await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key }, tab.sessionId);
        return true;
      }
      case "page.select": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        const values = Array.isArray(args.value)
          ? args.value.map(String)
          : [String(args.value ?? "")];
        await this.evalInPage(
          tab,
          `(() => {
            const el = document.querySelector(${JSON.stringify(sel)});
            if (!el || el.tagName !== "SELECT") throw new Error("Select element not found");
            const targets = new Set(${JSON.stringify(values)});
            for (const opt of el.options) {
              opt.selected = targets.has(opt.value) || targets.has(opt.text);
            }
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
          })()`,
        );
        return true;
      }
      case "page.hover": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        await this.evalInPage(
          tab,
          `(() => {
            const el = document.querySelector(${JSON.stringify(sel)});
            if (!el) throw new Error("Element not found");
            el.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
            el.dispatchEvent(new MouseEvent("mouseenter", { bubbles: true }));
          })()`,
        );
        return true;
      }
      case "page.scroll": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        if (typeof args.selector === "string" && args.selector) {
          const sel = normalizeTargetSelector(args.selector, tab);
          await this.evalInPage(
            tab,
            `document.querySelector(${JSON.stringify(sel)})?.scrollIntoView({ block: "center" })`,
          );
        } else {
          const x = Number(args.x ?? 0);
          const y = Number(args.y ?? 500);
          await this.evalInPage(
            tab,
            `window.scrollBy(${JSON.stringify(x)}, ${JSON.stringify(y)})`,
          );
        }
        return true;
      }
      case "page.check":
      case "page.uncheck": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        const checked = action === "page.check";
        await this.evalInPage(
          tab,
          `(() => {
            const el = document.querySelector(${JSON.stringify(sel)});
            if (!el) throw new Error("Checkbox/radio not found");
            if (Boolean(el.checked) !== ${checked}) el.click();
          })()`,
        );
        return true;
      }
      case "page.setFiles": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const sel = normalizeTargetSelector(String(args.target ?? ""), tab);
        const requestedPaths = Array.isArray(args.paths) ? args.paths.map(String) : [];
        const resolvedPaths: string[] = [];
        for (const p of requestedPaths) {
          const resolved = await resolveSandboxPath(p, this.mounts, {
            defaultCwd: this.defaultCwd,
            stateDir: this.opts.getHandle().stateDir,
            requireWritable: false,
          });
          resolvedPaths.push(resolved.hostPath);
        }
        const cdp = await this.ensureInitialized();
        const doc = await cdp.send<{ root: { nodeId: number } }>(
          "DOM.getDocument",
          {},
          tab.sessionId,
        );
        const found = await cdp.send<{ nodeId: number }>(
          "DOM.querySelector",
          { nodeId: doc.root.nodeId, selector: sel },
          tab.sessionId,
        );
        if (!found.nodeId) {
          throw new Error(`File input not found: "${args.target}"`);
        }
        await cdp.send(
          "DOM.setFileInputFiles",
          { nodeId: found.nodeId, files: resolvedPaths },
          tab.sessionId,
        );
        return { uploaded: resolvedPaths.length };
      }
      case "page.evaluate": {
        assertBrowserWriteAllowed(this.opts.policy, action);
        const tab = await this.getOrCreateTab(tabId);
        const expr = String(args.expression ?? "");
        const isFn = Boolean(args.isFunction);
        const argJson = JSON.stringify(args.arg);
        const finalExpr = isFn ? `(${expr})(${argJson})` : expr;
        const val = await this.evalInPage<unknown>(tab, finalExpr, true, 15_000);
        return val === undefined ? null : this.opts.redactor.redactValue(val);
      }
      default:
        throw new Error(`Unknown browser broker action "${action}"`);
    }
  }

  async runScript(
    req: BrowserScriptRequest,
    signal?: AbortSignal,
  ): Promise<BrowserScriptResult> {
    if (this.activeRun) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        "Another browser_script is already running in this sandbox",
      );
    }
    if (!this.brokerEndpoint) {
      throw new Error("Browser broker is not started");
    }

    const startMs = Date.now();
    const timeoutMs = Math.min(
      req.timeoutMs ?? this.opts.policy.defaultTimeoutMs,
      this.opts.policy.maxTimeoutMs,
    );

    const tab = await this.getOrCreateTab(req.tabId);
    const runToken = crypto.randomBytes(24).toString("base64url");
    const run: ActiveScriptRun = {
      token: runToken,
      tabId: tab.tabId,
      actionsCount: 0,
      pollCount: 0,
      screenshots: [],
      deadlineMs: startMs + timeoutMs,
    };
    this.activeRun = run;

    const handle = this.opts.getHandle();
    const runTag = crypto.randomBytes(6).toString("hex");
    const runnerFileName = `.sbaw-browser-runner-${runTag}.mjs`;
    const cfgFileName = `.sbaw-browser-cfg-${runTag}.json`;
    const runnerHostPath = path.join(handle.homeDir, runnerFileName);
    const cfgHostPath = path.join(handle.homeDir, cfgFileName);
    await fs.writeFile(runnerHostPath, BROWSER_SCRIPT_RUNNER_SOURCE, { mode: 0o600 });
    await fs.writeFile(
      cfgHostPath,
      JSON.stringify({
        brokerUrl: this.brokerEndpoint.url,
        ...(this.brokerEndpoint.type === "unix"
          ? { brokerSock: this.brokerEndpoint.sandboxPath }
          : {}),
        brokerToken: runToken,
        tabId: tab.tabId,
        code: req.code,
      }),
      { mode: 0o600 },
    );

    const sandboxRunnerPath =
      handle.driver === "bwrap"
        ? path.posix.join("/home/sandbox", runnerFileName)
        : runnerHostPath;
    const sandboxCfgPath =
      handle.driver === "bwrap"
        ? path.posix.join("/home/sandbox", cfgFileName)
        : cfgHostPath;

    const runnerBin =
      handle.driver === "bwrap" ? path.basename(process.execPath) : process.execPath;
    const runnerCmd = `"${runnerBin}" run "${sandboxRunnerPath}" "${sandboxCfgPath}"`;
    this.opts.audit.log(this.sandboxId, "browser.script.start", {
      tabId: tab.tabId,
      codeBytes: Buffer.byteLength(req.code, "utf8"),
      timeoutMs,
    });

    try {
      const execResult = await runStatelessExec({
        driver: this.opts.driver,
        handle,
        command: runnerCmd,
        processCwd: handle.driver === "bwrap" ? "/home/sandbox" : handle.homeDir,
        timeoutMs,
        limits: {
          ...this.opts.limits,
          maxTimeoutMs: this.opts.policy.maxTimeoutMs,
        },
        signal,
      });

      const activeTab = this.tabs.get(run.tabId) ?? this.tabs.get(this.activeTabId ?? "");
      if (activeTab) {
        await this.refreshTabMeta(activeTab).catch(() => {});
      }

      const durationMs = Date.now() - startMs;
      const completed = run.completed;

      const result: BrowserScriptResult = completed
        ? {
            ok: completed.ok,
            result: this.opts.redactor.redactValue(completed.result),
            ...(completed.error
              ? { error: this.opts.redactor.redactText(completed.error) }
              : {}),
            logs: completed.logs,
            screenshots: run.screenshots,
            activeTabId: activeTab?.tabId,
            url: activeTab?.url,
            title: activeTab?.title,
            actionsCount: run.actionsCount,
            durationMs,
            timedOut: execResult.timedOut,
            truncated: execResult.truncated,
          }
        : {
            ok: false,
            result: null,
            error: execResult.timedOut
              ? `browser_script timed out after ${timeoutMs}ms`
              : this.opts.redactor.redactText(
                  (
                    execResult.stderr ||
                    execResult.stdout ||
                    "browser_script failed to complete"
                  ).trim(),
                ),
            logs: [],
            screenshots: run.screenshots,
            activeTabId: activeTab?.tabId,
            url: activeTab?.url,
            title: activeTab?.title,
            actionsCount: run.actionsCount,
            durationMs,
            timedOut: execResult.timedOut,
            truncated: execResult.truncated,
          };

      this.opts.audit.log(this.sandboxId, "browser.script.done", {
        ok: result.ok,
        tabId: result.activeTabId,
        actionsCount: result.actionsCount,
        screenshots: result.screenshots.length,
        durationMs: result.durationMs,
        timedOut: result.timedOut,
      });

      return result;
    } finally {
      this.activeRun = null;
      await fs.rm(runnerHostPath, { force: true }).catch(() => {});
      await fs.rm(cfgHostPath, { force: true }).catch(() => {});
    }
  }

  async switchMode(req: BrowserSwitchModeRequest): Promise<BrowserSwitchModeResult> {
    if (!this.opts.policy.enabled) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        "Browser tools are disabled for this sandbox (enable with --browser isolated)",
      );
    }
    if (this.opts.policy.mode !== "isolated") {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        'browser_switch_mode is only supported when --browser is "isolated"',
      );
    }
    if (!this.opts.policy.allowHeadful) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.POLICY_DENIED,
        "Switching to headful mode is disabled (start host with --browser-allow-headful)",
      );
    }
    if (this.activeRun) {
      throw new SandboxAnywhereRpcError(
        RPC_ERROR_CODES.LIMIT_EXCEEDED,
        "Cannot switch browser mode while browser_script is running",
      );
    }

    const targetHeadless = req.mode === "headless";
    if (this.currentHeadless === targetHeadless && this.cdp && !this.cdp.isClosed()) {
      const active = this.activeTabId ? this.tabs.get(this.activeTabId) : undefined;
      if (active) await this.refreshTabMeta(active).catch(() => {});
      return {
        mode: req.mode,
        headless: this.currentHeadless,
        restoredTabs: this.tabs.size,
        activeTabId: active?.tabId,
        url: active?.url,
      };
    }

    // Preserve tab URLs & active tab while keeping the SAME userDataDir (cookies/localStorage/session)
    const savedTabs: Array<{ url: string; wasActive: boolean }> = [];
    for (const tab of this.tabs.values()) {
      await this.refreshTabMeta(tab).catch(() => {});
      savedTabs.push({ url: tab.url, wasActive: tab.tabId === this.activeTabId });
    }

    await this.stopBrowserProcessOnly();
    this.currentHeadless = targetHeadless;

    this.opts.audit.log(this.sandboxId, "browser.switch_mode", {
      mode: req.mode,
      headless: this.currentHeadless,
      ...(req.reason ? { reason: this.opts.redactor.redactText(req.reason) } : {}),
      tabsToRestore: savedTabs.length,
    });

    await this.ensureInitialized();

    let activeTab: OwnedTab | undefined;
    for (const item of savedTabs) {
      const shouldNav = item.url && /^https?:\/\//i.test(item.url);
      let tab: OwnedTab;
      if (shouldNav) {
        try {
          tab = await this.createTab(item.url);
        } catch {
          tab = await this.createTab();
        }
      } else {
        tab = await this.createTab();
      }
      if (item.wasActive) {
        activeTab = tab;
      }
    }

    if (activeTab) {
      this.activeTabId = activeTab.tabId;
      await this.cdp
        ?.send("Target.activateTarget", { targetId: activeTab.targetId })
        .catch(() => {});
    } else if (this.tabs.size > 0) {
      activeTab = this.tabs.values().next().value;
      if (activeTab) this.activeTabId = activeTab.tabId;
    }

    return {
      mode: req.mode,
      headless: this.currentHeadless,
      restoredTabs: this.tabs.size,
      activeTabId: activeTab?.tabId,
      url: activeTab?.url,
    };
  }

  private async terminateBrowserProcess(proc: ChildProcess): Promise<void> {
    const pid = proc.pid;
    const sendSignal = (sig: NodeJS.Signals) => {
      if (pid) {
        try {
          // Kill the entire Chrome process group (main + renderer/GPU/network helpers)
          process.kill(-pid, sig);
          return;
        } catch {
          // fall through to single-PID signal
        }
      }
      try {
        proc.kill(sig);
      } catch {
        // already exited
      }
    };

    const alreadyExited = proc.exitCode !== null || proc.signalCode !== null;
    if (!alreadyExited) {
      sendSignal("SIGTERM");
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          sendSignal("SIGKILL");
          resolve();
        }, 1500);
        proc.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    } else if (pid) {
      // Ensure no lingering helper subprocesses remain in the group
      sendSignal("SIGKILL");
    }
  }

  private async stopBrowserProcessOnly(): Promise<void> {
    if (this.cdp && !this.cdp.isClosed()) {
      await this.cdp.send("Browser.close", {}, undefined, 1500).catch(() => {});
      this.cdp.close();
    }
    this.cdp = null;
    this.tabs.clear();
    this.activeTabId = null;

    if (this.browserProcess) {
      const proc = this.browserProcess;
      this.browserProcess = null;
      await this.terminateBrowserProcess(proc);
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.activeRun = null;

    if (this.brokerServer) {
      const srv = this.brokerServer;
      this.brokerServer = null;
      this.brokerEndpoint = null;
      srv.closeAllConnections?.();
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 300);
        timer.unref?.();
        srv.close(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }

    if (this.brokerSocketDir) {
      const dir = this.brokerSocketDir;
      this.brokerSocketDir = null;
      await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
    }

    // In CDP mode, close only sandbox-owned tabs and NEVER close the user's external Chrome instance.
    if (this.cdp && !this.cdp.isClosed()) {
      if (this.opts.policy.mode === "cdp") {
        for (const tab of this.tabs.values()) {
          await this.cdp.send("Target.closeTarget", { targetId: tab.targetId }, undefined, 1500).catch(() => {});
        }
      } else {
        await this.cdp.send("Browser.close", {}, undefined, 1500).catch(() => {});
      }
      this.cdp.close();
    }
    this.cdp = null;
    this.tabs.clear();
    this.activeTabId = null;

    if (this.browserProcess) {
      const proc = this.browserProcess;
      this.browserProcess = null;
      await this.terminateBrowserProcess(proc);
    }

    if (this.browserProxy) {
      const proxy = this.browserProxy;
      this.browserProxy = null;
      await proxy.stop().catch(() => {});
    }

    if (this.userDataDir) {
      const dir = this.userDataDir;
      this.userDataDir = null;
      this.downloadDir = null;
      await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  }
}
