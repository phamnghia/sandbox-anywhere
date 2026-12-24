/**
 * Self-contained JavaScript runner executed INSIDE the OS sandbox (`sandbox-exec` / `bwrap`).
 * Reads its configuration from a temporary 0600 JSON file passed as `process.argv[2]`
 * (keeps tokens/code out of `env`/`ps` and works reliably even when a runtime clears
 * `process.env` inside macOS Seatbelt). Every browser/page call goes through the
 * host-agent Browser Action Broker authenticated by a per-call random bearer token.
 */
export const BROWSER_SCRIPT_RUNNER_SOURCE = String.raw`
import fs from "node:fs";

const configPath = process.argv[2] || "";
const runnerConfig = configPath
  ? JSON.parse(fs.readFileSync(configPath, "utf8"))
  : {};

const brokerUrl = runnerConfig.brokerUrl || "";
const brokerSock = runnerConfig.brokerSock || "";
const brokerToken = runnerConfig.brokerToken || "";
const initialTabId = runnerConfig.tabId || "";
const scriptCode = runnerConfig.code ?? "";

const logs = [];
let totalLogBytes = 0;
const MAX_LOG_BYTES = 64 * 1024;

function formatArg(v) {
  if (typeof v === "string") return v;
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

function pushLog(level, args) {
  const text = args.map(formatArg).join(" ");
  const bytes = Buffer.byteLength(text, "utf8");
  if (totalLogBytes + bytes <= MAX_LOG_BYTES) {
    totalLogBytes += bytes;
    logs.push({ level, text });
  }
}

const capturedConsole = {
  log: (...args) => pushLog("log", args),
  info: (...args) => pushLog("log", args),
  debug: (...args) => pushLog("log", args),
  warn: (...args) => pushLog("warn", args),
  error: (...args) => pushLog("error", args),
};

async function brokerPost(endpoint, payload) {
  const fetchOpts = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + brokerToken,
    },
    body: JSON.stringify(payload),
  };
  if (brokerSock) {
    fetchOpts.unix = brokerSock;
  }
  const res = await fetch(brokerUrl + endpoint, fetchOpts);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const msg = (data && data.error) || ("Broker HTTP " + res.status);
    throw new Error(msg);
  }
  return data;
}

async function callAction(action, args) {
  const data = await brokerPost("/action", { action, args });
  return data ? data.result : undefined;
}

function createPage(tabId) {
  return {
    tabId,
    goto: (url, opts) => callAction("page.goto", { tabId, url, ...(opts || {}) }),
    reload: (opts) => callAction("page.reload", { tabId, ...(opts || {}) }),
    back: () => callAction("page.back", { tabId }),
    forward: () => callAction("page.forward", { tabId }),
    url: () => callAction("page.url", { tabId }),
    title: () => callAction("page.title", { tabId }),
    waitForSelector: (selector, opts) =>
      callAction("page.waitForSelector", { tabId, selector, ...(opts || {}) }),
    waitForURL: async (pattern, opts) => {
      if (pattern instanceof RegExp) {
        const timeoutMs = Math.max(100, Number((opts && opts.timeoutMs) ?? 10_000));
        const end = Date.now() + timeoutMs;
        let lastUrl = "";
        while (Date.now() < end) {
          lastUrl = String((await callAction("page.pollUrl", { tabId })) ?? "");
          if (pattern.global || pattern.sticky) pattern.lastIndex = 0;
          if (pattern.test(lastUrl)) {
            return lastUrl;
          }
          const remaining = end - Date.now();
          if (remaining <= 0) break;
          await new Promise((r) => setTimeout(r, Math.min(150, remaining)));
        }
        throw new Error(
          'Timed out waiting for URL matching "' +
            pattern.toString() +
            '" (current: ' +
            lastUrl +
            ")",
        );
      }
      return callAction("page.waitForURL", {
        tabId,
        pattern: String(pattern),
        ...(opts || {}),
      });
    },
    waitForLoadState: (state, opts) =>
      callAction("page.waitForLoadState", { tabId, state, ...(opts || {}) }),
    waitForTimeout: (ms) => callAction("page.waitForTimeout", { tabId, ms }),
    snapshot: (opts) => callAction("page.snapshot", { tabId, ...(opts || {}) }),
    text: (selector) => callAction("page.text", { tabId, selector }),
    markdown: (selector) => callAction("page.markdown", { tabId, selector }),
    html: (selector) => callAction("page.html", { tabId, selector }),
    attribute: (selector, name) =>
      callAction("page.attribute", { tabId, selector, name }),
    screenshot: (opts) => callAction("page.screenshot", { tabId, ...(opts || {}) }),
    consoleLogs: () => callAction("page.consoleLogs", { tabId }),
    networkErrors: () => callAction("page.networkErrors", { tabId }),
    click: (target, opts) =>
      callAction("page.click", { tabId, target, ...(opts || {}) }),
    fill: (target, value) => callAction("page.fill", { tabId, target, value }),
    type: (target, text, opts) =>
      callAction("page.type", { tabId, target, text, ...(opts || {}) }),
    press: (key, target) => callAction("page.press", { tabId, key, target }),
    select: (target, value) => callAction("page.select", { tabId, target, value }),
    hover: (target) => callAction("page.hover", { tabId, target }),
    scroll: (opts) => callAction("page.scroll", { tabId, ...(opts || {}) }),
    check: (target) => callAction("page.check", { tabId, target }),
    uncheck: (target) => callAction("page.uncheck", { tabId, target }),
    setFiles: (target, paths) =>
      callAction("page.setFiles", {
        tabId,
        target,
        paths: Array.isArray(paths) ? paths : [paths],
      }),
    evaluate: (fnOrExpr, arg) =>
      callAction("page.evaluate", {
        tabId,
        expression: typeof fnOrExpr === "function" ? fnOrExpr.toString() : String(fnOrExpr),
        isFunction: typeof fnOrExpr === "function",
        arg,
      }),
    close: () => callAction("browser.closePage", { tabId }),
  };
}

const browser = {
  tabs: () => callAction("browser.tabs", {}),
  newPage: async (url) => {
    const tab = await callAction("browser.newPage", url ? { url } : {});
    return createPage(tab.tabId);
  },
  page: (tabId) => createPage(tabId),
  closePage: (tabId) => callAction("browser.closePage", { tabId }),
};

const page = createPage(initialTabId);

function sanitizeResult(value) {
  if (value === undefined) return null;
  try {
    return JSON.parse(JSON.stringify(value));
  } catch {
    return String(value);
  }
}

(async () => {
  try {
    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    const fn = new AsyncFunction("browser", "page", "console", scriptCode);
    const result = await fn(browser, page, capturedConsole);
    await brokerPost("/complete", {
      ok: true,
      result: sanitizeResult(result),
      logs,
    });
  } catch (err) {
    const message = err && err.message ? err.message : String(err);
    await brokerPost("/complete", {
      ok: false,
      result: null,
      error: message,
      logs,
    });
    process.exitCode = 1;
  }
})();
`;
