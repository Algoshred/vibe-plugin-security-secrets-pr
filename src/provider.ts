/**
 * GitleaksProvider — implements SecurityProvider for stage `pull_request.fast`.
 *
 * Spawns the pinned Gitleaks binary with `--redact` and SARIF output,
 * sanitizes the SARIF artifact before persisting/hashing/uploading so raw
 * secrets and personal commit-author metadata are never retained, normalizes
 * findings into NormalizedFinding[] (category: "secret"), and returns the
 * sanitized SARIF as an evidence artifact.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import { normalizeSarif } from "@vibecontrols/vibe-plugin-security/normalizer";
import { resolveToolPath } from "@vibecontrols/vibe-plugin-security/tool-installer";
import type {
  NormalizedFinding,
  ScanEvidenceArtifact,
  SecurityProvider,
  SecurityProviderMetadata,
  SecurityScanInput,
  SecurityScanResult,
  SecurityScanSummary,
  SecurityStage,
} from "@vibecontrols/vibe-plugin-security/types";

import { GITLEAKS_VERSION, TOOLS_MANIFEST } from "./tools-manifest.js";

interface GitleaksConfig {
  configPath?: string;
  ignorePath?: string;
  historyDepth?: number;
  extraArgs?: string[];
}

const REDACTED_PLACEHOLDER = "REDACTED";
const SENSITIVE_PROPERTY_KEYS = new Set([
  "secret",
  "match",
  "author",
  "authoremail",
  "email",
  "committer",
  "committeremail",
  "commitauthor",
]);
const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;

/**
 * Build Gitleaks CLI arguments with mandatory secret redaction (`--redact`).
 * Any caller-supplied `extraArgs` attempting to disable redaction (e.g.
 * `--redact=0`, `--no-redact`) are stripped and `--redact` is always enforced.
 */
export function buildGitleaksArgs(
  repoLocalPath: string,
  sarifPath: string,
  cfg: GitleaksConfig = {},
): string[] {
  const args = [
    "detect",
    "--source",
    repoLocalPath,
    "--report-format",
    "sarif",
    "--report-path",
    sarifPath,
    "--no-banner",
    "--exit-code",
    "0",
    "--redact",
  ];
  if (cfg.configPath) args.push("--config", cfg.configPath);
  if (cfg.extraArgs) {
    for (let i = 0; i < cfg.extraArgs.length; i++) {
      const arg = cfg.extraArgs[i];
      if (!arg) continue;
      if (arg === "--redact" || arg === "-r") {
        // Skip optional value if next token is not another flag.
        const next = cfg.extraArgs[i + 1];
        if (next && !next.startsWith("-")) i++;
        continue;
      }
      if (arg.startsWith("--redact=") || arg === "--no-redact") continue;
      args.push(arg);
    }
  }
  return args;
}

function scrubString(value: string, secretValues: ReadonlySet<string>): string {
  let out = value;
  for (const secret of secretValues) {
    if (secret && secret !== REDACTED_PLACEHOLDER && out.includes(secret)) {
      out = out.split(secret).join(REDACTED_PLACEHOLDER);
    }
  }
  return out.replace(EMAIL_RE, "[REDACTED_EMAIL]");
}

/**
 * Defense-in-depth SARIF sanitizer. Strips raw secret values from snippets,
 * properties, messages, and fingerprints, and removes personal commit-author
 * metadata (author name/email) while preserving non-secret metadata such as
 * ruleId, file URI, line/column numbers, commit SHA, date, and tags.
 */
export function sanitizeSarifReport(rawSarif: string): string {
  const parsed = JSON.parse(rawSarif) as {
    runs?: Array<{
      results?: Array<{
        ruleId?: string;
        level?: string;
        message?: { text?: string; [k: string]: unknown };
        locations?: Array<{
          physicalLocation?: {
            artifactLocation?: { uri?: string };
            region?: {
              startLine?: number;
              startColumn?: number;
              endLine?: number;
              endColumn?: number;
              snippet?: { text?: string; [k: string]: unknown };
              [k: string]: unknown;
            };
            [k: string]: unknown;
          };
          [k: string]: unknown;
        }>;
        partialFingerprints?: Record<string, string>;
        properties?: Record<string, unknown>;
        [k: string]: unknown;
      }>;
      [k: string]: unknown;
    }>;
    [k: string]: unknown;
  };

  for (const run of parsed.runs ?? []) {
    for (const res of run.results ?? []) {
      const secretsToScrub = new Set<string>();

      // Collect any raw secret or snippet text before scrubbing so occurrences in
      // message.text or partialFingerprints are also replaced.
      if (res.properties && typeof res.properties === "object") {
        for (const [k, v] of Object.entries(res.properties)) {
          const lower = k.toLowerCase();
          if ((lower === "secret" || lower === "match") && typeof v === "string" && v.length > 0) {
            secretsToScrub.add(v);
          }
        }
      }

      for (const loc of res.locations ?? []) {
        const snippetText = loc.physicalLocation?.region?.snippet?.text;
        if (typeof snippetText === "string" && snippetText.length > 0) {
          if (snippetText !== REDACTED_PLACEHOLDER) {
            secretsToScrub.add(snippetText);
          }
          if (loc.physicalLocation?.region?.snippet) {
            loc.physicalLocation.region.snippet.text = REDACTED_PLACEHOLDER;
          }
        }
      }

      if (res.properties && typeof res.properties === "object") {
        const cleanedProps: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(res.properties)) {
          if (SENSITIVE_PROPERTY_KEYS.has(k.toLowerCase())) continue;
          cleanedProps[k] = typeof v === "string" ? scrubString(v, secretsToScrub) : v;
        }
        res.properties = cleanedProps;
      }

      if (res.message && typeof res.message.text === "string") {
        res.message.text = scrubString(res.message.text, secretsToScrub);
      }

      if (res.partialFingerprints && typeof res.partialFingerprints === "object") {
        const cleanedFp: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.partialFingerprints)) {
          if (SENSITIVE_PROPERTY_KEYS.has(k.toLowerCase())) continue;
          cleanedFp[k] = typeof v === "string" ? scrubString(v, secretsToScrub) : v;
        }
        res.partialFingerprints = cleanedFp;
      }
    }
  }

  return JSON.stringify(parsed, null, 2);
}

export class GitleaksProvider implements SecurityProvider {
  readonly name = "gitleaks";
  readonly stage: SecurityStage = "pull_request.fast";
  readonly toolVersion = GITLEAKS_VERSION;

  private host?: HostServices;
  private toolPath?: string;
  private active = new Map<string, ChildProcess>();

  async init(host: HostServices): Promise<void> {
    this.host = host;
  }

  async ensureToolInstalled(): Promise<void> {
    const dataDir = this.host?.getDataDir?.() ?? path.join(os.homedir(), ".boff/vibecontrols");
    const gitleaksEntry = TOOLS_MANIFEST.gitleaks;
    if (!gitleaksEntry) {
      throw new Error("gitleaks entry missing from TOOLS_MANIFEST");
    }
    this.toolPath = await resolveToolPath(
      {
        dataDir,
        log: {
          info: (m) => this.host?.logger?.info?.("gitleaks-provider", m),
          warn: (m) => this.host?.logger?.warn?.("gitleaks-provider", m),
          error: (m) => this.host?.logger?.error?.("gitleaks-provider", m),
        },
      },
      "gitleaks",
      gitleaksEntry,
    );
  }

  async run(input: SecurityScanInput): Promise<SecurityScanResult> {
    if (!this.toolPath) {
      await this.ensureToolInstalled();
    }
    if (!this.toolPath) throw new Error("gitleaks-provider: toolPath unavailable");

    const cfg = (input.config as GitleaksConfig) ?? {};
    const sarifPath = path.join(input.workdir, "gitleaks.sarif");
    const args = buildGitleaksArgs(input.repoLocalPath, sarifPath, cfg);

    const startedAt = Date.now();
    input.onProgress?.({ pct: 5, message: "Starting Gitleaks scan" });

    const result = await this.spawnAndWait(input.runId, args);
    if (result.code !== 0 && result.code !== 1) {
      // gitleaks returns 1 when findings are present (still success for us).
      // Any other non-zero exit indicates a real error.
      return {
        runId: input.runId,
        status: "errored",
        findings: [],
        evidence: [],
        durationMs: Date.now() - startedAt,
        summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        errorReason: `gitleaks exited ${result.code}: ${result.stderr.slice(0, 500)}`,
      };
    }

    input.onProgress?.({ pct: 80, message: "Parsing and sanitizing SARIF report" });

    let findings: NormalizedFinding[] = [];
    let evidence: ScanEvidenceArtifact[] = [];
    try {
      const raw = await fs.readFile(sarifPath, "utf-8");
      const sanitized = sanitizeSarifReport(raw);
      await fs.writeFile(sarifPath, sanitized, { encoding: "utf-8", mode: 0o600 });
      findings = normalizeSarif(sanitized, this.name, "secret");
      const sha256 = createHash("sha256").update(sanitized).digest("hex");
      const stat = await fs.stat(sarifPath);
      evidence = [
        {
          type: "sarif",
          localPath: sarifPath,
          sha256,
          sizeBytes: stat.size,
        },
      ];
    } catch (err) {
      // Remove any malformed/unsanitized SARIF file so unredacted bytes never linger.
      await fs.unlink(sarifPath).catch(() => undefined);
      this.host?.logger?.warn?.("gitleaks-provider", `no valid SARIF produced: ${String(err)}`);
    }

    input.onProgress?.({ pct: 100, message: "Scan complete" });
    const summary: SecurityScanSummary = summarize(findings);

    return {
      runId: input.runId,
      status: "succeeded",
      findings,
      evidence,
      durationMs: Date.now() - startedAt,
      summary,
    };
  }

  async cancel(runId: string): Promise<void> {
    const child = this.active.get(runId);
    if (!child) return;
    try {
      child.kill("SIGTERM");
      // Best-effort SIGKILL after 5s.
      setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          /* already gone */
        }
      }, 5000);
    } finally {
      this.active.delete(runId);
    }
  }

  metadata(): SecurityProviderMetadata {
    return {
      stage: this.stage,
      supportedProfiles: [
        "backend",
        "frontend",
        "cli",
        "sdk",
        "mcp",
        "chrome-extension",
        "vscode-extension",
      ],
      toolVersion: this.toolVersion,
      description: "Gitleaks SARIF-output secrets scan for pull_request.fast",
    };
  }

  private spawnAndWait(
    runId: string,
    args: string[],
  ): Promise<{ code: number | null; stdout: string; stderr: string }> {
    if (!this.toolPath) throw new Error("gitleaks-provider: toolPath unavailable");
    return new Promise((resolve) => {
      const child = spawn(this.toolPath as string, args, {
        stdio: ["ignore", "pipe", "pipe"],
      });
      this.active.set(runId, child);
      let stdout = "";
      let stderr = "";
      child.stdout?.on("data", (b: Buffer) => (stdout += b.toString()));
      child.stderr?.on("data", (b: Buffer) => (stderr += b.toString()));
      child.on("close", (code) => {
        this.active.delete(runId);
        resolve({ code, stdout, stderr });
      });
      child.on("error", (err) => {
        this.active.delete(runId);
        resolve({ code: -1, stdout, stderr: `${stderr}\n${String(err)}` });
      });
    });
  }
}

function summarize(findings: NormalizedFinding[]): SecurityScanSummary {
  const s: SecurityScanSummary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) s[f.severity]++;
  return s;
}
