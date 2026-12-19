import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  AuditLogger,
  SandboxRuntime,
  SecretRedactor,
  isEnvFilePath,
  isSensitiveEnvKey,
  redactEnvFileContent,
  type AuditEvent,
} from "@sandbox-anywhere/host-agent";
import { selectIsolationDriver } from "@sandbox-anywhere/isolation";

describe("SecretRedactor unit tests", () => {
  test("detects .env files while excluding template examples", () => {
    expect(isEnvFilePath("/workspace/repo/.env")).toBe(true);
    expect(isEnvFilePath("/workspace/repo/.env.local")).toBe(true);
    expect(isEnvFilePath("/workspace/repo/.env.production")).toBe(true);
    expect(isEnvFilePath("/workspace/repo/prod.env")).toBe(true);
    expect(isEnvFilePath("/workspace/repo/.envrc")).toBe(true);

    expect(isEnvFilePath("/workspace/repo/.env.example")).toBe(false);
    expect(isEnvFilePath("/workspace/repo/.env.sample")).toBe(false);
    expect(isEnvFilePath("/workspace/repo/.env.template")).toBe(false);
    expect(isEnvFilePath("/workspace/repo/config.ts")).toBe(false);
  });

  test("redacts all non-empty values in .env files including multiline values while keeping keys and comments", () => {
    const raw = [
      "# App config",
      "PORT=3000",
      "EMPTY_VAR=",
      'EMPTY_QUOTED=""',
      "export API_KEY=super-secret-value",
      "DB_PASS=abc#123",
      'RSA_KEY="-----BEGIN PRIVATE KEY-----',
      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
      '-----END PRIVATE KEY-----"',
      "APP_NAME=my-service",
    ].join("\n");

    const redacted = redactEnvFileContent(raw);
    expect(redacted).toContain("# App config");
    expect(redacted).toContain("PORT=[REDACTED:ENV]");
    expect(redacted).toContain("EMPTY_VAR=");
    expect(redacted).toContain('EMPTY_QUOTED=""');
    expect(redacted).toContain("export API_KEY=[REDACTED:ENV]");
    expect(redacted).toContain("DB_PASS=[REDACTED:ENV]");
    expect(redacted).toContain("APP_NAME=[REDACTED:ENV]");
    expect(redacted).not.toContain("3000");
    expect(redacted).not.toContain("super-secret-value");
    expect(redacted).not.toContain("abc#123");
    expect(redacted).not.toContain("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw");
    expect(redacted).not.toContain("my-service");
  });

  test("redacts passwords, URL credentials, Authorization headers, API keys, JWTs, PEM keys, CLI flags, and emails", () => {
    const redactor = new SecretRedactor();
    const input = [
      "DATABASE_URL=postgres://admin:s3cr3tPass!@db.internal.local:5432/prod",
      "REDIS_URL=redis://:redisSecret99@10.0.0.5:6379",
      "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
      "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456",
      "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx",
      "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
      '{"password": "my-json-password", "apiKey": "plain-api-key-123", "email": "alice.smith@company.com"}',
      "curl --password superSecretCliPass --token cliTok123 https://api.example.com",
      "Contact bob+ops@example.org for access.",
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----",
    ].join("\n");

    const output = redactor.redactText(input);

    expect(output).not.toContain("s3cr3tPass!");
    expect(output).not.toContain("redisSecret99");
    expect(output).not.toContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
    expect(output).not.toContain("sk-proj-abcdefghijklmnopqrstuvwxyz123456");
    expect(output).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwx");
    expect(output).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(output).not.toContain("my-json-password");
    expect(output).not.toContain("plain-api-key-123");
    expect(output).not.toContain("alice.smith@company.com");
    expect(output).not.toContain("superSecretCliPass");
    expect(output).not.toContain("cliTok123");
    expect(output).not.toContain("bob+ops@example.org");
    expect(output).not.toContain("MIIEowIBAAKCAQEAtestkeydata");

    expect(output).toContain("postgres://admin:[REDACTED:PASSWORD]@db.internal.local:5432/prod");
    expect(output).toContain("redis://:[REDACTED:PASSWORD]@10.0.0.5:6379");
    expect(output).toContain("[REDACTED:EMAIL]");
    expect(output).toContain("[REDACTED:PRIVATE_KEY]");
    expect(output).toContain("[REDACTED:PASSWORD]");
  });

  test("avoids false positives on normal source code, Unix PWD, scoped npm packages, and env references", () => {
    const redactor = new SecretRedactor();
    const safeText = [
      "PWD=/workspace/repo",
      "NODE_ENV=production",
      "AUTHOR=JaneDoe",
      'import { foo } from "@sandbox-anywhere/protocol";',
      "const password = process.env.DB_PASSWORD;",
      "const token: string = import.meta.env.VITE_TOKEN;",
      "interface AuthConfig { password: string; enabled: boolean; secret: null; }",
      "mkdir -p /workspace/repo/src",
      "https://github.com/org/repo",
    ].join("\n");

    expect(redactor.redactText(safeText)).toBe(safeText);
    expect(isSensitiveEnvKey("PWD")).toBe(false);
    expect(isSensitiveEnvKey("AUTHOR")).toBe(false);
    expect(isSensitiveEnvKey("DB_PASSWORD")).toBe(true);
    expect(isSensitiveEnvKey("STRIPE_SECRET_KEY")).toBe(true);
  });

  test("supports disabling redaction, category toggles, custom patterns, and extraValues", () => {
    const disabled = new SecretRedactor({ enabled: false });
    expect(disabled.redactText("email=user@example.com password=secret")).toBe(
      "email=user@example.com password=secret",
    );

    const noEmail = new SecretRedactor({ emails: false });
    const outNoEmail = noEmail.redactText("email=user@example.com password=mysecret");
    expect(outNoEmail).toContain("user@example.com");
    expect(outNoEmail).not.toContain("mysecret");

    const custom = new SecretRedactor({
      customPatterns: ["CUST-[0-9]{6}"],
      extraValues: ["MyLiteralTopSecret123"],
    });
    const outCustom = custom.redactText("ticket CUST-123456 value MyLiteralTopSecret123");
    expect(outCustom).toBe("ticket [REDACTED:CUSTOM] value [REDACTED:SECRET]");
  });
});

describe("SandboxRuntime redaction integration", () => {
  let tmpRoot: string;
  let repoDir: string;
  let runtime: SandboxRuntime;
  const auditEvents: AuditEvent[] = [];

  beforeAll(async () => {
    tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "sbx-redact-test-"));
    repoDir = path.join(tmpRoot, "repo");
    await fs.mkdir(repoDir, { recursive: true });

    await fs.writeFile(
      path.join(repoDir, ".env"),
      [
        "# Local env",
        "DATABASE_URL=postgres://dev:hunter2@localhost:5432/app",
        "ADMIN_EMAIL=admin@acme.io",
        "APP_SECRET=my-ultra-secret-value",
        "PORT=8080",
      ].join("\n"),
      "utf8",
    );

    await fs.writeFile(
      path.join(repoDir, ".env.example"),
      ["PORT=8080", "DATABASE_URL=", "SUPPORT_EMAIL=real-person@acme.io"].join("\n"),
      "utf8",
    );

    const driver = await selectIsolationDriver();
    const audit = new AuditLogger({
      onEvent: (e) => auditEvents.push(e),
    });

    runtime = await SandboxRuntime.create({
      sandboxId: "sbx_redact_test",
      mode: "ephemeral",
      driver,
      mounts: [{ hostPath: repoDir, alias: "repo", mode: "rw" }],
      network: { mode: "none" },
      baseEnv: {
        INJECTED_API_SECRET: "injected-secret-998877",
      },
      auditLogger: audit,
    });
  });

  afterAll(async () => {
    await runtime?.close();
    await fs.rm(tmpRoot, { recursive: true, force: true });
  });

  test("redacts .env via fs.read while keeping .env.example non-secret values readable", async () => {
    const envRead = (await runtime.handleRpc("fs.read", {
      path: "/workspace/repo/.env",
    })) as { content: string };

    expect(envRead.content).toContain("DATABASE_URL=[REDACTED:ENV]");
    expect(envRead.content).toContain("ADMIN_EMAIL=[REDACTED:ENV]");
    expect(envRead.content).toContain("APP_SECRET=[REDACTED:ENV]");
    expect(envRead.content).toContain("PORT=[REDACTED:ENV]");
    expect(envRead.content).not.toContain("hunter2");
    expect(envRead.content).not.toContain("admin@acme.io");
    expect(envRead.content).not.toContain("my-ultra-secret-value");

    const exampleRead = (await runtime.handleRpc("fs.read", {
      path: "/workspace/repo/.env.example",
    })) as { content: string };
    expect(exampleRead.content).toContain("PORT=8080");
    // Real email inside .env.example is still redacted
    expect(exampleRead.content).toContain("SUPPORT_EMAIL=[REDACTED:EMAIL]");
    expect(exampleRead.content).not.toContain("real-person@acme.io");
  });

  test("redacts stdout, stderr, baseEnv secrets, and audit logs in exec.run", async () => {
    const res = (await runtime.handleRpc("exec.run", {
      command:
        'cat /workspace/repo/.env; echo "leak=$INJECTED_API_SECRET"; echo "err user@domain.com password=badpass" >&2',
    })) as { stdout: string; stderr: string; exitCode: number };

    expect(res.exitCode).toBe(0);
    expect(res.stdout).not.toContain("hunter2");
    expect(res.stdout).not.toContain("admin@acme.io");
    expect(res.stdout).not.toContain("my-ultra-secret-value");
    expect(res.stdout).not.toContain("injected-secret-998877");
    expect(res.stderr).not.toContain("user@domain.com");
    expect(res.stderr).not.toContain("badpass");
    expect(res.stderr).toContain("[REDACTED:EMAIL]");
    expect(res.stderr).toContain("[REDACTED:PASSWORD]");

    // Audit log must also have redacted the command string!
    const execEvent = auditEvents.find(
      (e) => e.event === "exec.run" && typeof e.details?.command === "string" && e.details.command.includes("cat /workspace/repo/.env"),
    );
    expect(execEvent).toBeDefined();
    expect(String(execEvent?.details?.command)).not.toContain("user@domain.com");
    expect(String(execEvent?.details?.command)).not.toContain("badpass");
  });

  test("redacts background process logs and command metadata", async () => {
    const proc = (await runtime.handleRpc("proc.start", {
      command: 'echo "bg token=ghp_1234567890abcdefghijklmnopqrstuvwx mail=ops@acme.io password=bgSecret123"',
    })) as { processId: string; command: string };

    expect(proc.command).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwx");
    expect(proc.command).not.toContain("ops@acme.io");
    expect(proc.command).not.toContain("bgSecret123");

    await new Promise((r) => setTimeout(r, 150));

    const logs = (await runtime.handleRpc("proc.logs", {
      processId: proc.processId,
    })) as { output: string };

    expect(logs.output).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwx");
    expect(logs.output).not.toContain("ops@acme.io");
    expect(logs.output).not.toContain("bgSecret123");
    expect(logs.output).toContain("[REDACTED:EMAIL]");
    expect(logs.output).toContain("[REDACTED:PASSWORD]");

    const list = (await runtime.handleRpc("proc.list", {})) as {
      processes: Array<{ command: string }>;
    };
    expect(list.processes.every((p) => !p.command.includes("bgSecret123"))).toBe(true);
  });
});
