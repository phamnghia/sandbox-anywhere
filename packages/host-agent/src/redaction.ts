import type { RedactionConfig } from "@sandbox-anywhere/protocol";

const ENV_TEMPLATE_BASENAMES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.dist",
  "example.env",
  "sample.env",
  "template.env",
]);

const SAFE_ENV_KEYS = new Set([
  "PWD",
  "OLDPWD",
  "HOME",
  "PATH",
  "SHELL",
  "USER",
  "LOGNAME",
  "TERM",
  "LANG",
  "LC_ALL",
  "TMPDIR",
  "TMP",
  "TEMP",
  "HOSTNAME",
  "NODE_ENV",
  "SANDBOX_ANYWHERE_SANDBOX_ID",
  "SANDBOX_ANYWHERE_WORKSPACE",
]);

const SENSITIVE_ENV_KEY_RX =
  /(?:^|[_.-])(password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|authorization|basic[_-]?auth|credential|credentials|database[_-]?url|db[_-]?url|redis[_-]?url|mongo(?:db)?[_-]?(?:url|uri)|postgres(?:ql)?[_-]?url|mysql[_-]?url|connection[_-]?string|dsn|jwt|signing[_-]?key|encryption[_-]?key|webhook[_-]?secret|session[_-]?secret|cookie|bearer|smtp[_-]?pass|mail[_-]?pass|aws[_-]?secret|aws[_-]?session)(?:$|[_.-])/i;

const PASSWORD_KEY_HINT_RX = /(?:password|passwd|pass|pwd)/i;

const PEM_PRIVATE_KEY_RX =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// Matches protocol://user:pass@host or protocol://:pass@host
const URL_CREDENTIALS_RX =
  /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^:\s/@'"`]*):([^@\s/'"`]+)@/g;

// Authorization headers & Bearer/Basic tokens
const AUTH_HEADER_RX =
  /(\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([^\s'"`,;]+)/gi;
const BEARER_TOKEN_RX = /(\bBearer\s+)([A-Za-z0-9._~+/=-]{16,})/g;

// Well-known high-precision provider API keys & tokens
const KNOWN_TOKEN_PATTERNS: Array<{ rx: RegExp; category: string }> = [
  // OpenAI / Anthropic / Stripe
  { rx: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g, category: "API_KEY" },
  { rx: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, category: "API_KEY" },
  // GitHub
  { rx: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, category: "TOKEN" },
  { rx: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, category: "TOKEN" },
  // GitLab
  { rx: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, category: "TOKEN" },
  // AWS Access Key ID
  { rx: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, category: "API_KEY" },
  // Google API key
  { rx: /\bAIza[0-9A-Za-z_-]{35}\b/g, category: "API_KEY" },
  // Slack
  { rx: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, category: "TOKEN" },
  // npm
  { rx: /\bnpm_[A-Za-z0-9]{20,}\b/g, category: "TOKEN" },
  // Sandbox Anywhere tokens & user API keys
  { rx: /\bsbx_(?:join|node|mcp|sess)_[A-Za-z0-9_-]{10,}\b/g, category: "TOKEN" },
  { rx: /\bsbaw_[A-Za-z0-9_-]{10,}\b/g, category: "API_KEY" },
  // JWTs (header.payload.signature)
  { rx: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, category: "TOKEN" },
];

// CLI flags like --password=foo, --token "bar", --api-key baz
const CLI_SECRET_FLAG_RX =
  /((?:--password|--passwd|--pass|--secret|--token|--api-key|--auth-token|--client-secret)(?:=|\s+))(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s'"`]+))/gi;

// Key-value assignments in env output, JSON, YAML, TOML, INI, JS/TS objects
// Use [ \t]* around separator so an empty assignment like "DATABASE_URL=\nNEXT_VAR=..." never consumes the next line.
const KV_SECRET_RX =
  /(^|[ \t,{[(;\n])(["']?)([A-Za-z_][A-Za-z0-9_.-]{1,63})\2([ \t]*[:=][ \t]*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;'"`}\])#]+))/gm;

// Shell commands with sensitive KEY=VALUE right after an opening quote, e.g. echo "password=secret"
const QUOTED_SHELL_KV_RX =
  /(["'])([A-Za-z_][A-Za-z0-9_.-]{1,63})(=)([^\s,;'"`}\])#]+)/g;

// Standard email addresses
const EMAIL_RX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

const NON_SECRET_LITERALS = new Set([
  "",
  "true",
  "false",
  "null",
  "undefined",
  "none",
  "nil",
  "string",
  "number",
  "boolean",
  "object",
  "unknown",
  "any",
  "void",
]);

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isNonSecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (trimmed.includes("[REDACTED")) return true;
  if (NON_SECRET_LITERALS.has(trimmed.toLowerCase())) return true;
  // Variable references / template interpolations in code or config
  if (
    trimmed.startsWith("$") ||
    trimmed.startsWith("process.env.") ||
    trimmed.startsWith("import.meta.env.") ||
    trimmed.startsWith("os.environ") ||
    trimmed.startsWith("env(") ||
    /^\{\{.*\}\}$/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

/**
 * Returns true if the given file path refers to a `.env` file whose values should be
 * redacted in full (excluding `.env.example`, `.env.sample`, `.env.template`, `.env.dist`).
 */
export function isEnvFilePath(filePath?: string): boolean {
  if (!filePath) return false;
  const base = filePath.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (!base || ENV_TEMPLATE_BASENAMES.has(base)) return false;
  return base === ".env" || base === ".envrc" || base.startsWith(".env.") || base.endsWith(".env");
}

/**
 * Returns true if an environment variable or config key name indicates a secret/credential.
 */
export function isSensitiveEnvKey(key: string): boolean {
  const clean = key.trim();
  if (!clean) return false;
  if (SAFE_ENV_KEYS.has(clean.toUpperCase())) return false;
  return SENSITIVE_ENV_KEY_RX.test(clean);
}

/**
 * Redacts all non-empty values in a `.env` file while preserving key names, comments,
 * and line structure so agents can still inspect which env variables are configured.
 */
export function redactEnvFileContent(content: string, placeholder = "[REDACTED:ENV]"): string {
  const lines = content.split(/\r?\n/);
  const out: string[] = [];
  let activeQuote: '"' | "'" | null = null;

  for (const line of lines) {
    if (activeQuote !== null) {
      // Inside a multi-line quoted value: redact continuation lines until closing quote
      const quoteIdx = line.indexOf(activeQuote);
      if (quoteIdx !== -1 && (quoteIdx === 0 || line[quoteIdx - 1] !== "\\")) {
        activeQuote = null;
      }
      out.push(placeholder);
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      out.push(line);
      continue;
    }

    const match = line.match(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*)(.*)$/);
    if (!match) {
      out.push(line);
      continue;
    }

    const prefix = match[1]!;
    const rawValue = match[2] ?? "";
    const trimmedValue = rawValue.trim();

    if (!trimmedValue || trimmedValue === '""' || trimmedValue === "''") {
      out.push(line);
      continue;
    }

    // Check for multi-line opening quote
    if (
      (trimmedValue.startsWith('"') &&
        (trimmedValue.length === 1 || !trimmedValue.endsWith('"') || trimmedValue.endsWith('\\"')) ) ||
      (trimmedValue.startsWith("'") &&
        (trimmedValue.length === 1 || !trimmedValue.endsWith("'")))
    ) {
      activeQuote = trimmedValue[0] as '"' | "'";
    }

    out.push(`${prefix}${placeholder}`);
  }

  return out.join("\n");
}

export interface RedactTextOptions {
  /** Virtual or host file path when redacting file contents (enables full .env redaction). */
  filePath?: string;
}

export class SecretRedactor {
  readonly enabled: boolean;
  private readonly redactEnv: boolean;
  private readonly redactSecrets: boolean;
  private readonly redactEmails: boolean;
  private readonly customPlaceholder?: string;
  private readonly customRegexes: RegExp[];
  private readonly literalRegex?: RegExp;

  constructor(config: RedactionConfig = {}, baseEnv?: Record<string, string>) {
    this.enabled = config.enabled !== false;
    this.redactEnv = config.env !== false;
    this.redactSecrets = config.secrets !== false;
    this.redactEmails = config.emails !== false;
    this.customPlaceholder = config.placeholder;
    this.customRegexes = (config.customPatterns ?? []).map((pattern) => new RegExp(pattern, "g"));

    const explicitValues = new Set<string>();
    for (const v of config.extraValues ?? []) {
      if (v && v.length >= 6) explicitValues.add(v);
    }
    if (this.redactEnv && baseEnv) {
      for (const [k, v] of Object.entries(baseEnv)) {
        if (v && v.length >= 6 && isSensitiveEnvKey(k)) {
          explicitValues.add(v);
        }
      }
    }

    if (explicitValues.size > 0) {
      const sorted = Array.from(explicitValues).sort((a, b) => b.length - a.length);
      this.literalRegex = new RegExp(sorted.map(escapeRegExp).join("|"), "g");
    }
  }

  private tag(category: string): string {
    return this.customPlaceholder ?? `[REDACTED:${category}]`;
  }

  redactText(text: string, options?: RedactTextOptions): string {
    if (!this.enabled || !text) return text;

    let result = text;

    // 1. Explicit secret values (e.g. sensitive baseEnv values or extraValues)
    if (this.literalRegex) {
      result = result.replace(this.literalRegex, this.tag("SECRET"));
    }

    // 2. Full .env file redaction (preserves keys & comments, redacts all values)
    if (this.redactEnv && options?.filePath && isEnvFilePath(options.filePath)) {
      result = redactEnvFileContent(result, this.tag("ENV"));
    }

    if (this.redactSecrets) {
      // 3. PEM Private key blocks
      result = result.replace(PEM_PRIVATE_KEY_RX, this.tag("PRIVATE_KEY"));

      // 4. Embedded URL credentials (must run before email redaction so user:pass@host isn't misread as email)
      result = result.replace(
        URL_CREDENTIALS_RX,
        (_m, proto: string, user: string, pass: string) => {
          if (pass.startsWith("[REDACTED")) return _m;
          return `${proto}${user}:${this.tag("PASSWORD")}@`;
        },
      );

      // 5. Authorization headers & Bearer tokens
      result = result.replace(AUTH_HEADER_RX, (_m, prefix: string, value: string) => {
        if (value.startsWith("[REDACTED")) return _m;
        return `${prefix}${this.tag("TOKEN")}`;
      });
      result = result.replace(BEARER_TOKEN_RX, (_m, prefix: string, value: string) => {
        if (value.startsWith("[REDACTED")) return _m;
        return `${prefix}${this.tag("TOKEN")}`;
      });

      // 6. Well-known provider API keys, JWTs, tokens
      for (const { rx, category } of KNOWN_TOKEN_PATTERNS) {
        result = result.replace(rx, this.tag(category));
      }

      // 7. CLI flags (--password, --token, --secret, --api-key, etc.)
      result = result.replace(
        CLI_SECRET_FLAG_RX,
        (full, prefix: string, dq?: string, sq?: string, bare?: string) => {
          const val = dq ?? sq ?? bare ?? "";
          if (isNonSecretValue(val)) return full;
          const cat = PASSWORD_KEY_HINT_RX.test(prefix) ? "PASSWORD" : "SECRET";
          const replacement = this.tag(cat);
          if (dq !== undefined) return `${prefix}"${replacement}"`;
          if (sq !== undefined) return `${prefix}'${replacement}'`;
          return `${prefix}${replacement}`;
        },
      );
    }

    // 8. Sensitive KEY=VALUE / KEY: VALUE assignments (env dumps, JSON, YAML, INI, configs)
    if (this.redactEnv || this.redactSecrets) {
      result = result.replace(
        KV_SECRET_RX,
        (
          full,
          lead: string,
          keyQuote: string,
          key: string,
          sep: string,
          dq?: string,
          sq?: string,
          bare?: string,
        ) => {
          if (!isSensitiveEnvKey(key)) return full;
          const isEnvStyle = sep.includes("=") && !keyQuote;
          if (isEnvStyle && !this.redactEnv && !this.redactSecrets) return full;
          if (!isEnvStyle && !this.redactSecrets) return full;

          const val = dq ?? sq ?? bare ?? "";
          if (isNonSecretValue(val)) return full;
          // Authorization: Bearer/Basic/Token headers are already redacted by AUTH_HEADER_RX
          if (/^authorization$/i.test(key) && /^(?:bearer|basic|token)$/i.test(val)) {
            return full;
          }

          const category = PASSWORD_KEY_HINT_RX.test(key)
            ? "PASSWORD"
            : isEnvStyle && this.redactEnv
              ? "ENV"
              : "SECRET";
          const replacement = this.tag(category);

          if (dq !== undefined) return `${lead}${keyQuote}${key}${keyQuote}${sep}"${replacement}"`;
          if (sq !== undefined) return `${lead}${keyQuote}${key}${keyQuote}${sep}'${replacement}'`;
          return `${lead}${keyQuote}${key}${keyQuote}${sep}${replacement}`;
        },
      );

      result = result.replace(
        QUOTED_SHELL_KV_RX,
        (full, quote: string, key: string, eq: string, val: string) => {
          if (!isSensitiveEnvKey(key) || isNonSecretValue(val)) return full;
          const category = PASSWORD_KEY_HINT_RX.test(key)
            ? "PASSWORD"
            : this.redactEnv
              ? "ENV"
              : "SECRET";
          return `${quote}${key}${eq}${this.tag(category)}`;
        },
      );
    }

    // 9. Email addresses
    if (this.redactEmails) {
      result = result.replace(EMAIL_RX, this.tag("EMAIL"));
    }

    // 10. User-supplied custom patterns
    for (const rx of this.customRegexes) {
      result = result.replace(rx, this.tag("CUSTOM"));
    }

    return result;
  }

  /**
   * Recursively redacts string values inside an arbitrary object/array (for audit logs).
   */
  redactValue<T>(value: T, depth = 0): T {
    if (!this.enabled || depth > 8 || value === null || value === undefined) {
      return value;
    }
    if (typeof value === "string") {
      return this.redactText(value) as unknown as T;
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactValue(item, depth + 1)) as unknown as T;
    }
    if (typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        if (typeof v === "string" && isSensitiveEnvKey(k) && !isNonSecretValue(v)) {
          out[k] = this.tag(PASSWORD_KEY_HINT_RX.test(k) ? "PASSWORD" : "SECRET");
        } else {
          out[k] = this.redactValue(v, depth + 1);
        }
      }
      return out as T;
    }
    return value;
  }
}
