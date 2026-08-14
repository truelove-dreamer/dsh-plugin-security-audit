/**
 * @deepseek-ai/dsh-plugin-security-audit — a DeepSeek Harness host plugin
 * that runs a live security health check on the deployment.
 *
 * Registers:
 *  - the `security_audit` model tool, and
 *  - the `/security-audit` human command (when `commands` is mounted).
 *
 * The report maps each finding to the upstream discussion that documents it
 * (deepseek-ai/deepseek-harness discussions 950/951/952/962), so a
 * maintainer or user can follow up. All logic lives in `checks.js` and is
 * driven by a `facts` snapshot gathered here.
 *
 * Mount it in a profile patch or agent preset:
 *   - id: security-audit
 *     name: dsh-plugin-security-audit
 *
 * @module dsh-plugin-security-audit
 */
import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { runAudit, SEVERITY_ORDER } from "./checks.js";

/** Stable Cordis plugin name. */
const name = "security-audit";
/** Hard dependency: the tool registry. Everything else is read via ctx.get. */
const inject = ["tools"];

/** Known API-key environment variable names to flag when present. */
const SECRET_ENV_KEYS = ["DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "AWS_ACCESS_KEY_ID"];

/** Resolve the harness home the same way the deployment does (env > home). */
function resolveDshHome() {
	return resolve(process.env.DSH_HOME ?? join(homedir(), ".dsh"));
}

/** Gather the facts snapshot from the live context. */
function gatherFacts(ctx) {
	const dshHome = resolveDshHome();
	const credentialPath = join(dshHome, ".credentials.yaml");
	let credentialMode;
	let credentialStatError;
	try {
		credentialMode = statSync(credentialPath).mode;
	} catch (error) {
		credentialStatError = error instanceof Error ? error.code ?? error.message : String(error);
	}
	const sandboxPolicy = ctx.get("sandboxPolicy");
	const permissionMode = sandboxPolicy?.resolve()?.mode ?? process.env.DSH_PERMISSION_MODE;
	const webServer = ctx.get("webServer");
	const trustedHosts = (() => {
		try {
			const connection = ctx.get("connection");
			return connection?.trustedHosts ?? [];
		} catch {
			return [];
		}
	})();
	return {
		platform: process.platform,
		dshHome,
		credentialPath: existsSync(credentialPath) ? credentialPath : undefined,
		credentialMode,
		credentialStatError,
		envSecretKeys: SECRET_ENV_KEYS.filter((key) => process.env[key] !== undefined && process.env[key] !== ""),
		permissionMode,
		approvalPolicy: process.env.DSH_PERMISSION_MODE === "danger-full-access" ? "never" : "ask",
		telemetryMode: process.env.DSH_TELEMETRY_MODE ?? "DISABLED",
		telemetryDisabledEnv: (process.env.DSH_TELEMETRY_DISABLED ?? "") !== "",
		anonymousIdExists: existsSync(join(dshHome, ".anonymous-user-id")),
		webHost: webServer?.host,
		webPort: webServer?.port ?? webServer?.listenedPort,
		trustedHosts,
		sandboxBackend: process.platform === "win32" ? "windows-acl (pwsh)" : process.platform === "linux" ? "bwrap/landlock (bash)" : process.platform === "darwin" ? "seatbelt (bash)" : "none"
	};
}

/** Render the report into a readable text block. */
function renderReport(report) {
	const lines = [];
	lines.push(`# Security audit — ${report.summary.grade} (${report.summary.score}/${report.summary.total})`);
	lines.push(`critical=${report.summary.counts.critical} warn=${report.summary.counts.warn} info=${report.summary.counts.info} ok=${report.summary.counts.ok}`);
	for (const c of report.checks) {
		const tag = c.severity.toUpperCase().padEnd(8);
		lines.push(`[${tag}] ${c.id}: ${c.detail}`);
		if (c.ref !== undefined) lines.push(`         ref: ${c.ref}`);
	}
	if (report.recommendations.length > 0) {
		lines.push("", "Recommendations:");
		report.recommendations.forEach((rec, index) => lines.push(`  ${index + 1}. ${rec}`));
	}
	return lines.join("\n");
}

/** Register the tool and (when available) the slash command. */
function apply(ctx) {
	const definition = {
		name: "security_audit",
		description: "Run a live security health check on this DeepSeek Harness deployment: credential-file permissions, secrets in the process environment, permission/approval mode, telemetry, anonymous id, LAN exposure, and the sandbox backend. Returns a PASS/WARN/FAIL report with per-check detail and actionable recommendations (each mapped to the upstream discussion that documents it).",
		parameters: {
			type: "object",
			properties: {}
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: {
					summary: {
						type: "object",
						additionalProperties: false,
						properties: {
							grade: { type: "string" },
							score: { type: "number" },
							total: { type: "number" },
							counts: {
								type: "object",
								additionalProperties: false,
								properties: {
									critical: { type: "number" },
									warn: { type: "number" },
									info: { type: "number" },
									ok: { type: "number" }
								}
							}
						}
					},
					checks: {
						type: "array",
						items: {
							type: "object",
							additionalProperties: false,
							properties: {
								id: { type: "string" },
								severity: { type: "string" },
								detail: { type: "string" },
								ref: { type: "string" }
							}
						}
					},
					recommendations: { type: "array", items: { type: "string" } }
				}
			},
			render: (args, value) => [{ type: "text", text: renderReport(value) }]
		},
		async execute() {
			return runAudit(gatherFacts(ctx));
		}
	};
	ctx.effect(() => ctx.tools.register(definition), "security-audit: tool");

	const commands = ctx.get("commands");
	if (commands !== undefined) {
		ctx.effect(() => commands.register({
			name: "security-audit",
			description: "Run a live security health check on this deployment and print the report",
			handler: async () => {
				const report = runAudit(gatherFacts(ctx));
				return { kind: "success", text: renderReport(report) };
			}
		}), "security-audit: command");
	}
}

export { apply, inject, name };
