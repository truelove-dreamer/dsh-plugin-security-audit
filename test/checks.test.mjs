import { test } from "node:test";
import assert from "node:assert/strict";
import { runAudit, SEVERITY_ORDER } from "../lib/checks.js";

function baseFacts(overrides = {}) {
	return {
		platform: "linux",
		dshHome: "/home/alice/.dsh",
		credentialPath: "/home/alice/.dsh/.credentials.yaml",
		credentialMode: 0o600,
		credentialStatError: undefined,
		envSecretKeys: [],
		permissionMode: "workspace-write",
		approvalPolicy: "ask",
		telemetryMode: "DISABLED",
		telemetryDisabledEnv: false,
		anonymousIdExists: false,
		webHost: "127.0.0.1",
		webPort: 3080,
		trustedHosts: [],
		sandboxBackend: "bwrap/landlock (bash)",
		...overrides
	};
}

test("clean deployment passes", () => {
	const report = runAudit(baseFacts());
	assert.equal(report.summary.grade, "PASS");
	assert.equal(report.summary.counts.critical, 0);
	assert.equal(report.summary.counts.warn, 0);
});

test("world-readable credential file is critical", () => {
	const report = runAudit(baseFacts({ credentialMode: 0o644 }));
	assert.equal(report.summary.grade, "FAIL");
	const c = report.checks.find((x) => x.id === "credential_file_permissions");
	assert.equal(c.severity, "critical");
	assert.match(c.ref, /discussions\/962$/);
});

test("win32 credential check warns about ACL inheritance", () => {
	const report = runAudit(baseFacts({ platform: "win32" }));
	const c = report.checks.find((x) => x.id === "credential_file_permissions");
	assert.equal(c.severity, "warn");
	assert.match(c.detail, /DACL/);
});

test("env secrets warn", () => {
	const report = runAudit(baseFacts({ envSecretKeys: ["DEEPSEEK_API_KEY"] }));
	const c = report.checks.find((x) => x.id === "process_env_secrets");
	assert.equal(c.severity, "warn");
	assert.match(c.detail, /proc\/<pid>\/environ/);
});

test("0.0.0.0 bind is critical with discussion 950 ref", () => {
	const report = runAudit(baseFacts({ webHost: "0.0.0.0" }));
	assert.equal(report.summary.grade, "FAIL");
	const c = report.checks.find((x) => x.id === "lan_exposure");
	assert.equal(c.severity, "critical");
	assert.match(c.ref, /discussions\/950$/);
});

test("trusted hosts warn", () => {
	const report = runAudit(baseFacts({ trustedHosts: ["192.168.1.10"] }));
	const c = report.checks.find((x) => x.id === "lan_exposure");
	assert.equal(c.severity, "warn");
});

test("anonymous id present warns and references 952", () => {
	const report = runAudit(baseFacts({ anonymousIdExists: true }));
	const c = report.checks.find((x) => x.id === "anonymous_id");
	assert.equal(c.severity, "warn");
	assert.match(c.ref, /discussions\/952$/);
});

test("telemetry FULL warns", () => {
	const report = runAudit(baseFacts({ telemetryMode: "FULL" }));
	const c = report.checks.find((x) => x.id === "telemetry_mode");
	assert.equal(c.severity, "warn");
});

test("recommendations are actionable and reference companion plugins", () => {
	const report = runAudit(baseFacts({ credentialMode: 0o644 }));
	const joined = report.recommendations.join(" ");
	assert.match(joined, /dsh-plugin-search-gate/);
	assert.match(joined, /dsh-plugin-credential-guard/);
});

test("severity order is stable", () => {
	assert.deepEqual(SEVERITY_ORDER, ["critical", "warn", "info", "ok"]);
});
