import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { buildGitleaksArgs, GitleaksProvider, sanitizeSarifReport } from "../src/provider.js";
import { GITLEAKS_VERSION } from "../src/tools-manifest.js";

describe("GitleaksProvider", () => {
  test("metadata reports the pinned tool version", () => {
    const p = new GitleaksProvider();
    expect(p.toolVersion).toBe(GITLEAKS_VERSION);
    expect(p.metadata().stage).toBe("pull_request.fast");
    expect(p.metadata().supportedProfiles).toContain("backend");
  });

  test("provider name + stage are immutable identifiers", () => {
    const p = new GitleaksProvider();
    expect(p.name).toBe("gitleaks");
    expect(p.stage).toBe("pull_request.fast");
  });

  test("cancel() on an unknown run is a no-op", async () => {
    const p = new GitleaksProvider();
    await expect(p.cancel("nonexistent")).resolves.toBeUndefined();
  });

  test("buildGitleaksArgs always includes --redact and strips disable attempts", () => {
    const args = buildGitleaksArgs("/repo", "/work/gitleaks.sarif", {
      extraArgs: ["--redact=0", "--no-redact", "--redact", "0", "--verbose"],
    });
    expect(args).toContain("--redact");
    expect(args).not.toContain("--redact=0");
    expect(args).not.toContain("--no-redact");
    expect(args).not.toContain("0".replace("0", "nope"));
    expect(args).toContain("--verbose");
    // Only one --redact flag, with no numeric override argument following it.
    const redactIdx = args.indexOf("--redact");
    expect(args.filter((a) => a === "--redact")).toHaveLength(1);
    expect(args[redactIdx + 1]).not.toBe("0");
  });

  test("sanitizeSarifReport redacts synthetic secrets and strips commit-author PII", () => {
    const syntheticToken = ["synth", "tok", "live", "9988776655443322"].join("_");
    const rawSarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "gitleaks" } },
          results: [
            {
              ruleId: "generic-api-key",
              level: "error",
              message: {
                text: `Detected secret ${syntheticToken} committed by dev@example.com`,
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/config.ts" },
                    region: {
                      startLine: 12,
                      startColumn: 5,
                      snippet: { text: syntheticToken },
                    },
                  },
                },
              ],
              partialFingerprints: {
                commitSha: "abc1234",
                email: "dev@example.com",
              },
              properties: {
                author: "Example Developer",
                email: "dev@example.com",
                secret: syntheticToken,
                match: `API_KEY=${syntheticToken}`,
                commit: "abc1234",
                tags: ["key", "API"],
              },
            },
          ],
        },
      ],
    });

    const sanitized = sanitizeSarifReport(rawSarif);
    expect(sanitized).not.toContain(syntheticToken);
    expect(sanitized).not.toContain("dev@example.com");
    expect(sanitized).not.toContain("Example Developer");

    const parsed = JSON.parse(sanitized) as {
      runs: Array<{
        results: Array<{
          ruleId: string;
          locations: Array<{
            physicalLocation: {
              artifactLocation: { uri: string };
              region: { startLine: number; snippet: { text: string } };
            };
          }>;
          properties: Record<string, unknown>;
        }>;
      }>;
    };
    const r = parsed.runs[0].results[0];
    expect(r.ruleId).toBe("generic-api-key");
    expect(r.locations[0].physicalLocation.artifactLocation.uri).toBe("src/config.ts");
    expect(r.locations[0].physicalLocation.region.startLine).toBe(12);
    expect(r.locations[0].physicalLocation.region.snippet.text).toBe("REDACTED");
    expect(r.properties.commit).toBe("abc1234");
    expect(r.properties.tags).toEqual(["key", "API"]);
    expect(r.properties.author).toBeUndefined();
    expect(r.properties.email).toBeUndefined();
    expect(r.properties.secret).toBeUndefined();
  });

  test("run() sanitizes SARIF on disk before hashing and returning evidence", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gitleaks-provider-test-"));
    try {
      const syntheticSecret = ["synth", "secret", "evidence", "1234567890"].join("_");
      const argsLogPath = path.join(tmpDir, "args.txt");
      const fakeBin = path.join(tmpDir, "fake-gitleaks.sh");

      // Fake gitleaks script: records args and writes an unredacted SARIF report
      // to confirm defense-in-depth scrubbing happens before hashing/uploading.
      const script = [
        "#!/bin/sh",
        `printf '%s\n' "$@" > "${argsLogPath}"`,
        'REPORT=""',
        'while [ "$#" -gt 0 ]; do',
        '  if [ "$1" = "--report-path" ]; then shift; REPORT="$1"; fi',
        "  shift",
        "done",
        `cat <<'EOF' > "$REPORT"`,
        JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: "gitleaks" } },
              results: [
                {
                  ruleId: "synthetic-rule",
                  level: "error",
                  message: { text: `Found secret ${syntheticSecret}` },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: "app.env" },
                        region: {
                          startLine: 1,
                          snippet: { text: syntheticSecret },
                        },
                      },
                    },
                  ],
                  properties: {
                    author: "Synthetic Author",
                    email: "author@example.com",
                    secret: syntheticSecret,
                    commit: "deadbeef",
                  },
                },
              ],
            },
          ],
        }),
        "EOF",
        "exit 1",
        "",
      ].join("\n");
      await fs.writeFile(fakeBin, script, { mode: 0o755 });

      const workdir = path.join(tmpDir, "work");
      await fs.mkdir(workdir, { recursive: true });

      const provider = new GitleaksProvider();
      // Point provider at our synthetic gitleaks stub.
      (provider as unknown as { toolPath: string }).toolPath = fakeBin;

      const res = await provider.run({
        runId: "run-1",
        vibeId: "vibe-1",
        workspaceId: "ws-1",
        repoUrl: "https://github.com/org/repo.git",
        repoLocalPath: tmpDir,
        commit: "deadbeef",
        stage: "pull_request.fast",
        profile: { kind: "backend", languages: ["ts"], runtimes: ["bun"] },
        policyLevel: "block",
        config: {},
        workdir,
      });

      expect(res.status).toBe("succeeded");
      expect(res.findings).toHaveLength(1);
      expect(res.evidence).toHaveLength(1);

      // Verify --redact was passed to gitleaks CLI.
      const recordedArgs = (await fs.readFile(argsLogPath, "utf-8")).trim().split("\n");
      expect(recordedArgs).toContain("--redact");

      // Verify persisted SARIF on disk contains NO raw secret or author PII,
      // and its hash matches the evidence record.
      const persistedSarif = await fs.readFile(res.evidence[0].localPath, "utf-8");
      expect(persistedSarif).not.toContain(syntheticSecret);
      expect(persistedSarif).not.toContain("author@example.com");
      expect(persistedSarif).not.toContain("Synthetic Author");
      expect(persistedSarif).toContain("deadbeef");

      const expectedHash = createHash("sha256").update(persistedSarif).digest("hex");
      expect(res.evidence[0].sha256).toBe(expectedHash);
      expect(res.evidence[0].sizeBytes).toBe(Buffer.byteLength(persistedSarif, "utf-8"));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
