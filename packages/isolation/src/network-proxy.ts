import dns from "node:dns/promises";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";

export const DEFAULT_CONNECT_PORTS = [443, 80] as const;

export interface DomainProxyOptions {
  allowedDomains: string[];
  allowPrivateIps?: boolean;
  /** Explicitly allowed loopback TCP ports (e.g. [3000, 5173]) when host is localhost/127.0.0.1/::1. */
  allowedLoopbackPorts?: number[];
  /** Allowed destination ports for HTTP CONNECT tunnels (default: [443, 80]). */
  allowedConnectPorts?: number[];
  /** Maximum simultaneous client connections accepted by the proxy (default: 64). */
  maxConnections?: number;
  /** Upstream connect & socket idle timeout in ms (default: 30_000). */
  socketTimeoutMs?: number;
  /** Optional Unix socket path instead of 127.0.0.1 ephemeral port (used for Linux bwrap). */
  unixSocketPath?: string;
  onDecision?: (entry: {
    host: string;
    port: number;
    method: string;
    allowed: boolean;
    reason?: string;
  }) => void;
}

function stripBracketsAndZone(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  const zoneIdx = s.indexOf("%");
  if (zoneIdx !== -1) {
    s = s.slice(0, zoneIdx);
  }
  return s;
}

export function isDomainAllowed(hostname: string, allowedDomains: string[]): boolean {
  const normalizedHost = stripBracketsAndZone(hostname).replace(/\.$/, "");
  if (!normalizedHost) return false;

  for (const rawPattern of allowedDomains) {
    const pattern = stripBracketsAndZone(rawPattern).replace(/\.$/, "");
    if (!pattern) continue;

    if (pattern === "*") return true;

    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(2);
      if (normalizedHost === suffix || normalizedHost.endsWith("." + suffix)) {
        return true;
      }
      continue;
    }

    if (pattern.startsWith(".")) {
      const suffix = pattern.slice(1);
      if (normalizedHost === suffix || normalizedHost.endsWith("." + suffix)) {
        return true;
      }
      continue;
    }

    if (normalizedHost === pattern) {
      return true;
    }
  }

  return false;
}

/**
 * Checks whether a requested domain/wildcard pattern (e.g. `*.github.com` or `api.github.com`)
 * is strictly a subset of the host daemon's `hostAllowlist`.
 * Prevents a wildcard request (`*.github.com`) from widening an exact host entry (`github.com`).
 */
export function isDomainPatternSubset(
  requestedPattern: string,
  hostAllowlist: string[],
): boolean {
  const req = stripBracketsAndZone(requestedPattern).replace(/\.$/, "");
  if (!req) return false;

  const reqIsWildcard = req === "*" || req.startsWith("*.") || req.startsWith(".");
  if (!reqIsWildcard) {
    return isDomainAllowed(req, hostAllowlist);
  }

  const reqSuffix = req === "*" ? "*" : req.startsWith("*.") ? req.slice(2) : req.slice(1);

  for (const rawHost of hostAllowlist) {
    const host = stripBracketsAndZone(rawHost).replace(/\.$/, "");
    if (!host) continue;
    if (host === "*") return true;
    if (reqSuffix === "*") continue;

    if (host.startsWith("*.") || host.startsWith(".")) {
      const hostSuffix = host.startsWith("*.") ? host.slice(2) : host.slice(1);
      if (reqSuffix === hostSuffix || reqSuffix.endsWith("." + hostSuffix)) {
        return true;
      }
    }
  }

  return false;
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

/**
 * Parses any canonical or uncompressed IPv6 address (including embedded IPv4 suffixes)
 * into its 8 16-bit hextets so alternative representations like `0:0:0:0:0:0:0:1` cannot bypass checks.
 */
function parseIpv6Hextets(raw: string): number[] | null {
  const cleaned = stripBracketsAndZone(raw);
  if (!net.isIPv6(cleaned)) return null;

  let working = cleaned;
  // Convert embedded IPv4 tail (e.g. `::ffff:127.0.0.1` or `64:ff9b::169.254.169.254`) into 2 hextets
  const lastColon = working.lastIndexOf(":");
  const tail = working.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (!net.isIPv4(tail)) return null;
    const octets = tail.split(".").map((n) => Number.parseInt(n, 10));
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const nums: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
      nums.push(Number.parseInt(tok, 16));
    }
    return nums;
  };

  const left = parsePart(halves[0] ?? "");
  const right = halves.length === 2 ? parsePart(halves[1] ?? "") : [];
  if (!left || !right) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = stripBracketsAndZone(ip);

  if (net.isIPv4(cleaned)) {
    const [a = 0, b = 0, c = 0] = cleaned.split(".").map((n) => Number.parseInt(n, 10));
    return isPrivateOrReservedIpv4Octets(a, b, c);
  }

  const h = parseIpv6Hextets(cleaned);
  if (h) {
    const allZeroPrefix6 =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    // ::/128 (unspecified) & ::1/128 (loopback)
    if (allZeroPrefix6 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
    // ::/96 (IPv4-compatible)
    if (allZeroPrefix6) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if (
      h[0] === 0 &&
      h[1] === 0 &&
      h[2] === 0 &&
      h[3] === 0 &&
      h[4] === 0 &&
      h[5] === 0xffff
    ) {
      const a = (h[6]! >> 8) & 0xff;
      const b = h[6]! & 0xff;
      const c = (h[7]! >> 8) & 0xff;
      return isPrivateOrReservedIpv4Octets(a, b, c);
    }
    // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64 translation prefixes)
    if (h[0] === 0x0064 && h[1] === 0xff9b) return true;
    // 100::/64 (discard-only)
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
    // 2001:db8::/32 (documentation)
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
    // 2002::/16 (6to4 tunneling)
    if (h[0] === 0x2002) return true;
    // fc00::/7 (ULA)
    if ((h[0]! & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (link-local) & fec0::/10 (deprecated site-local)
    if ((h[0]! & 0xffc0) === 0xfe80 || (h[0]! & 0xffc0) === 0xfec0) return true;
    // ff00::/8 (multicast)
    if ((h[0]! & 0xff00) === 0xff00) return true;
    return false;
  }

  // Unrecognized address format: fail closed
  return true;
}

function isExplicitLoopbackHost(rawHostname: string): boolean {
  const h = stripBracketsAndZone(rawHostname).replace(/\.$/, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function isLoopbackIp(ip: string): boolean {
  const cleaned = stripBracketsAndZone(ip);
  if (net.isIPv4(cleaned)) {
    return cleaned.startsWith("127.");
  }
  const h = parseIpv6Hextets(cleaned);
  if (!h) return false;
  const allZeroPrefix6 =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  if (allZeroPrefix6 && h[6] === 0 && h[7] === 1) return true;
  if (
    h[0] === 0 &&
    h[1] === 0 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0xffff
  ) {
    return ((h[6]! >> 8) & 0xff) === 127;
  }
  return false;
}

async function resolveAndValidateUpstream(
  rawHostname: string,
  port: number,
  allowedDomains: string[],
  allowPrivateIps: boolean,
  allowedLoopbackPorts: Set<number>,
): Promise<{ allowed: true; ip: string; family: 4 | 6 } | { allowed: false; reason: string }> {
  const hostname = stripBracketsAndZone(rawHostname);
  const explicitLoopbackAllowed =
    isExplicitLoopbackHost(hostname) && allowedLoopbackPorts.has(port);

  if (!explicitLoopbackAllowed && !isDomainAllowed(hostname, allowedDomains)) {
    return { allowed: false, reason: `Domain "${hostname}" is not in allowedDomains` };
  }

  if (net.isIP(hostname)) {
    if (explicitLoopbackAllowed && isLoopbackIp(hostname)) {
      return { allowed: true, ip: hostname, family: net.isIPv6(hostname) ? 6 : 4 };
    }
    if (!allowPrivateIps && isPrivateOrReservedIp(hostname)) {
      return { allowed: false, reason: `Target IP "${hostname}" is private or reserved` };
    }
    return { allowed: true, ip: hostname, family: net.isIPv6(hostname) ? 6 : 4 };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch (err) {
    return {
      allowed: false,
      reason: `DNS lookup failed for "${hostname}": ${(err as Error).message}`,
    };
  }

  if (records.length === 0) {
    return { allowed: false, reason: `No DNS records for "${hostname}"` };
  }

  if (explicitLoopbackAllowed) {
    const loopbackRec = records.find((r) => isLoopbackIp(r.address));
    if (loopbackRec && records.every((r) => isLoopbackIp(r.address))) {
      return {
        allowed: true,
        ip: loopbackRec.address,
        family: loopbackRec.family === 6 ? 6 : 4,
      };
    }
    return {
      allowed: false,
      reason: `Loopback host "${hostname}" resolved to a non-loopback address`,
    };
  }

  if (!allowPrivateIps) {
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return {
          allowed: false,
          reason: `Domain "${hostname}" resolved to private/reserved IP ${rec.address}`,
        };
      }
    }
  }

  const chosen = records[0]!;
  return {
    allowed: true,
    ip: chosen.address,
    family: chosen.family === 6 ? 6 : 4,
  };
}

/**
 * Host-side HTTP + HTTPS CONNECT proxy that enforces domain allowlists,
 * destination port policies, connection caps, and SSRF IPv4/IPv6 filtering.
 */
export class LocalNetworkProxy {
  private server: http.Server | null = null;
  private readonly sockets = new Set<net.Socket>();
  private endpoint: { type: "tcp"; host: string; port: number } | { type: "unix"; path: string } | null = null;
  private readonly options: DomainProxyOptions;
  private readonly allowedConnectPorts: Set<number>;
  private readonly allowedLoopbackPorts: Set<number>;
  private readonly maxConnections: number;
  private readonly socketTimeoutMs: number;

  constructor(options: DomainProxyOptions) {
    this.options = options;
    this.allowedConnectPorts = new Set(options.allowedConnectPorts ?? DEFAULT_CONNECT_PORTS);
    this.allowedLoopbackPorts = new Set(
      (options.allowedLoopbackPorts ?? []).filter(
        (p) => Number.isInteger(p) && p >= 1 && p <= 65535,
      ),
    );
    this.maxConnections = options.maxConnections ?? 64;
    this.socketTimeoutMs = options.socketTimeoutMs ?? 30_000;
  }

  async start(): Promise<{ type: "tcp"; host: string; port: number } | { type: "unix"; path: string }> {
    if (this.endpoint) return this.endpoint;

    const server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    server.on("connection", (socket) => {
      if (this.sockets.size >= this.maxConnections) {
        socket.destroy();
        return;
      }
      socket.setTimeout(this.socketTimeoutMs, () => socket.destroy());
      this.sockets.add(socket);
      socket.once("close", () => this.sockets.delete(socket));
    });

    server.on("connect", (req, clientSocket, head) => {
      void this.handleConnect(req, clientSocket as net.Socket, head);
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      if (this.options.unixSocketPath) {
        server.listen(this.options.unixSocketPath, () => {
          server.removeListener("error", reject);
          this.endpoint = { type: "unix", path: this.options.unixSocketPath! };
          resolve();
        });
      } else {
        server.listen(0, "127.0.0.1", () => {
          server.removeListener("error", reject);
          const addr = server.address() as AddressInfo;
          this.endpoint = { type: "tcp", host: "127.0.0.1", port: addr.port };
          resolve();
        });
      }
    });

    this.server = server;
    return this.endpoint!;
  }

  getEndpoint() {
    return this.endpoint;
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    this.endpoint = null;
    for (const sock of this.sockets) {
      sock.destroy();
    }
    this.sockets.clear();
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(fallback);
        resolve();
      };
      const fallback = setTimeout(done, 500);
      fallback.unref?.();
      srv.close(done);
    });
  }

  private async handleConnect(
    req: http.IncomingMessage,
    clientSocket: net.Socket,
    head: Buffer,
  ): Promise<void> {
    clientSocket.pause();
    const rawTarget = req.url ?? "";
    const [hostname, port] = parseHostPort(rawTarget, 443);

    if (!hostname || !Number.isInteger(port) || port <= 0 || port > 65535) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const isAllowedLoopbackPort =
      isExplicitLoopbackHost(hostname) && this.allowedLoopbackPorts.has(port);

    if (!this.allowedConnectPorts.has(port) && !isAllowedLoopbackPort) {
      const reason = `CONNECT destination port ${port} is not permitted`;
      this.options.onDecision?.({ host: hostname, port, method: "CONNECT", allowed: false, reason });
      clientSocket.write(
        `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSandboxAnywhere proxy blocked: ${reason}\n`,
      );
      clientSocket.destroy();
      return;
    }

    const decision = await resolveAndValidateUpstream(
      hostname,
      port,
      this.options.allowedDomains,
      Boolean(this.options.allowPrivateIps),
      this.allowedLoopbackPorts,
    );

    this.options.onDecision?.({
      host: hostname,
      port,
      method: "CONNECT",
      allowed: decision.allowed,
      reason: decision.allowed ? undefined : decision.reason,
    });

    if (!decision.allowed) {
      clientSocket.write(
        `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSandboxAnywhere proxy blocked: ${decision.reason}\n`,
      );
      clientSocket.destroy();
      return;
    }

    const upstream = net.connect({
      host: decision.ip,
      port,
      family: decision.family,
    });
    upstream.setTimeout(this.socketTimeoutMs, () => {
      upstream.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    });

    upstream.once("connect", () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      clientSocket.resume();
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });

    upstream.on("error", () => {
      if (!clientSocket.destroyed) {
        clientSocket.write("HTTP/1.1 502 Bad Gateway\r\n\r\n");
        clientSocket.destroy();
      }
    });

    clientSocket.on("error", () => {
      if (!upstream.destroyed) upstream.destroy();
    });
  }

  private async handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    req.pause();
    let targetUrl: URL;
    try {
      targetUrl = new URL(req.url ?? "");
    } catch {
      req.resume();
      res.writeHead(400, { "Content-Type": "text/plain", Connection: "close" });
      res.end("Invalid proxy request URL\n");
      return;
    }

    if (targetUrl.protocol !== "http:") {
      req.resume();
      res.writeHead(400, { "Content-Type": "text/plain", Connection: "close" });
      res.end("Only http: requests or CONNECT tunnels are supported\n");
      return;
    }

    const hostname = stripBracketsAndZone(targetUrl.hostname);
    const port = targetUrl.port ? Number.parseInt(targetUrl.port, 10) : 80;

    if (!hostname || !Number.isInteger(port) || port <= 0 || port > 65535) {
      req.resume();
      res.writeHead(400, { "Content-Type": "text/plain", Connection: "close" });
      res.end("Invalid proxy request target\n");
      return;
    }

    const isAllowedLoopbackPort =
      isExplicitLoopbackHost(hostname) && this.allowedLoopbackPorts.has(port);

    if (!this.allowedConnectPorts.has(port) && !isAllowedLoopbackPort) {
      const reason = `HTTP destination port ${port} is not permitted`;
      this.options.onDecision?.({
        host: hostname,
        port,
        method: req.method ?? "GET",
        allowed: false,
        reason,
      });
      req.resume();
      res.writeHead(403, { "Content-Type": "text/plain", Connection: "close" });
      res.end(`SandboxAnywhere proxy blocked: ${reason}\n`);
      return;
    }

    const decision = await resolveAndValidateUpstream(
      hostname,
      port,
      this.options.allowedDomains,
      Boolean(this.options.allowPrivateIps),
      this.allowedLoopbackPorts,
    );

    this.options.onDecision?.({
      host: hostname,
      port,
      method: req.method ?? "GET",
      allowed: decision.allowed,
      reason: decision.allowed ? undefined : decision.reason,
    });

    if (!decision.allowed) {
      req.resume();
      res.writeHead(403, { "Content-Type": "text/plain", Connection: "close" });
      res.end(`SandboxAnywhere proxy blocked: ${decision.reason}\n`);
      return;
    }

    const headers = { ...req.headers };
    delete headers["proxy-connection"];
    delete headers["proxy-authorization"];
    headers.host = targetUrl.host;
    headers.connection = "close";

    const upstreamReq = http.request(
      {
        host: decision.ip,
        family: decision.family,
        port,
        method: req.method,
        path: targetUrl.pathname + targetUrl.search,
        headers,
        timeout: this.socketTimeoutMs,
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );

    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(new Error("Upstream connection timed out"));
    });

    upstreamReq.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain", Connection: "close" });
      }
      res.end(`Upstream error: ${err.message}\n`);
    });

    if (req.complete || req.readableEnded) {
      upstreamReq.end();
    } else {
      req.resume();
      req.pipe(upstreamReq);
    }
  }
}

function parseHostPort(authority: string, defaultPort: number): [string, number] {
  if (authority.startsWith("[")) {
    const closing = authority.indexOf("]");
    if (closing === -1) return ["", NaN];
    const host = authority.slice(1, closing);
    const rest = authority.slice(closing + 1);
    const port = rest.startsWith(":") ? Number.parseInt(rest.slice(1), 10) : defaultPort;
    return [host, port];
  }
  const idx = authority.lastIndexOf(":");
  if (idx === -1) return [authority, defaultPort];
  return [authority.slice(0, idx), Number.parseInt(authority.slice(idx + 1), 10)];
}
