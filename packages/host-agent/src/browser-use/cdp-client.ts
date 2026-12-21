export interface CdpEventMessage {
  method: string;
  params?: Record<string, unknown>;
  sessionId?: string;
}

type PendingCall = {
  resolve: (result: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
};

export type CdpEventHandler = (msg: CdpEventMessage) => void;

export async function resolveCdpWsUrl(rawUrl: string): Promise<string> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol === "ws:" || parsed.protocol === "wss:") {
    return rawUrl;
  }
  const base = rawUrl.replace(/\/+$/, "");
  const res = await fetch(`${base}/json/version`);
  if (!res.ok) {
    throw new Error(`Failed to fetch CDP version from ${base}/json/version: HTTP ${res.status}`);
  }
  const data = (await res.json()) as { webSocketDebuggerUrl?: string };
  if (!data.webSocketDebuggerUrl) {
    throw new Error(`CDP endpoint ${base}/json/version did not return webSocketDebuggerUrl`);
  }
  return data.webSocketDebuggerUrl;
}

export class CdpClient {
  private ws: WebSocket;
  private nextId = 1;
  private readonly pending = new Map<number, PendingCall>();
  private readonly listeners = new Map<string, Set<CdpEventHandler>>();
  private closed = false;

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.addEventListener("message", (event) => {
      const raw = typeof event.data === "string" ? event.data : String(event.data);
      let msg: {
        id?: number;
        result?: Record<string, unknown>;
        error?: { code?: number; message?: string; data?: string };
        method?: string;
        params?: Record<string, unknown>;
        sessionId?: string;
      };
      try {
        msg = JSON.parse(raw);
      } catch {
        return;
      }

      if (typeof msg.id === "number") {
        const call = this.pending.get(msg.id);
        if (!call) return;
        this.pending.delete(msg.id);
        clearTimeout(call.timer);
        if (msg.error) {
          const detail = msg.error.data ? ` (${msg.error.data})` : "";
          call.reject(
            new Error(
              `CDP error ${msg.error.code ?? ""}: ${msg.error.message ?? "unknown"}${detail}`.trim(),
            ),
          );
        } else {
          call.resolve(msg.result ?? {});
        }
        return;
      }

      if (typeof msg.method === "string") {
        const eventMsg: CdpEventMessage = {
          method: msg.method,
          params: msg.params,
          sessionId: msg.sessionId,
        };
        const set = this.listeners.get(msg.method);
        if (set) {
          for (const handler of set) {
            try {
              handler(eventMsg);
            } catch {
              // ignore listener errors
            }
          }
        }
      }
    });

    const failAll = (reason: string) => {
      if (this.closed) return;
      this.closed = true;
      for (const [id, call] of this.pending) {
        clearTimeout(call.timer);
        call.reject(new Error(reason));
        this.pending.delete(id);
      }
    };

    ws.addEventListener("close", () => failAll("CDP WebSocket closed"));
    ws.addEventListener("error", () => failAll("CDP WebSocket error"));
  }

  static async connect(wsUrl: string, timeoutMs = 10_000): Promise<CdpClient> {
    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        try {
          ws.close();
        } catch {
          // ignore
        }
        reject(new Error(`Timed out connecting to CDP at ${wsUrl}`));
      }, timeoutMs);
      ws.addEventListener(
        "open",
        () => {
          clearTimeout(timer);
          resolve();
        },
        { once: true },
      );
      ws.addEventListener(
        "error",
        () => {
          clearTimeout(timer);
          reject(new Error(`Failed to connect to CDP at ${wsUrl}`));
        },
        { once: true },
      );
    });
    return new CdpClient(ws);
  }

  isClosed(): boolean {
    return this.closed;
  }

  on(method: string, handler: CdpEventHandler): () => void {
    let set = this.listeners.get(method);
    if (!set) {
      set = new Set();
      this.listeners.set(method, set);
    }
    set.add(handler);
    return () => {
      set?.delete(handler);
      if (set && set.size === 0) {
        this.listeners.delete(method);
      }
    };
  }

  send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
    timeoutMs = 20_000,
  ): Promise<T> {
    if (this.closed) {
      return Promise.reject(new Error(`CDP client is closed (calling ${method})`));
    }
    const id = this.nextId++;
    const payload: Record<string, unknown> = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP command "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: resolve as (r: Record<string, unknown>) => void,
        reject,
        timer,
      });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const [id, call] of this.pending) {
      clearTimeout(call.timer);
      call.reject(new Error("CDP client closed"));
      this.pending.delete(id);
    }
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}
