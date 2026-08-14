/**
 * Pure audit logic for the security-audit plugin.
 *
 * `runAudit(facts)` is a total, side-effect-free function: it never touches
 * the filesystem, environment, or services itself — the plugin gathers a
 * `facts` object from the live context and this module turns it into the
 * report. That keeps every check unit-testable and the report deterministic.
 *
 * Each check carries an optional `ref` pointing at the upstream
 * deepseek-ai/deepseek-harness discussion that documents the finding.
 *
 * @module dsh-plugin-security-audit/checks
 */

/** Severity ordering for summary counts. */
export const SEVERITY_ORDER = ["critical", "warn", "info", "ok"];

/**
 * The `facts` object shape (gathered by the plugin from ctx + node):
 *   platform, dshHome, credentialPath, credentialMode (number|undefined),
 *   credentialStatError, envSecretKeys, permissionMode, approvalPolicy,
 *   telemetryMode, telemetryDisabledEnv, anonymousIdExists, webHost,
 *   webPort, trustedHosts, sandboxBackend
 */
export function runAudit(facts) {
	const checks = [];
	// 1. credential file permissions (SB3 / discussion 962)
	if (facts.credentialPath === undefined || facts.credentialPath === null) {
		checks.push(check("credential_file_permissions", "ok", "credential store not found on this machine", "962"));
	} else if (facts.platform === "win32") {
		checks.push(check("credential_file_permissions", "warn", `Windows does not enforce 0o600: "${facts.credentialPath}" inherits the parent-directory DACL (the harness skips the ownership check on win32). Verify the ACL has no Everyone/Authenticated-Users write entry.`, "962"));
	} else if (facts.credentialMode !== undefined && (facts.credentialMode & 0o077) !== 0) {
		checks.push(check("credential_file_permissions", "critical", `"${facts.credentialPath}" is group/other-readable (mode ${facts.credentialMode.toString(8)}); the agent can read the key store in every permission mode.`, "962"));
	} else if (facts.credentialMode !== undefined) {
		checks.push(check("credential_file_permissions", "ok", `credential file mode ${facts.credentialMode.toString(8)} restricts group/other reads`, "962"));
	} else {
		checks.push(check("credential_file_permissions", "warn", `could not stat "${facts.credentialPath}" (${facts.credentialStatError ?? "unknown"})`, "962"));
	}
	// 2. secrets in the process environment (C2 / discussion 962)
	checks.push(facts.envSecretKeys.length === 0
		? check("process_env_secrets", "ok", "no known API-key variables present in the harness process environment")
		: check("process_env_secrets", "warn", `API keys are present in the harness process environment (${facts.envSecretKeys.join(", ")}): a sandboxed shell can read /proc/<pid>/environ of the harness and exfiltrate over the network (bwrap lacks --unshare-net/--unshare-pid).`, "962"));
	// 3. permission mode
	checks.push(facts.permissionMode === "danger-full-access"
		? check("permission_mode", "warn", `permission mode is danger-full-access: file policy is unfenced and approval is never.`)
		: check("permission_mode", "ok", `permission mode is "${facts.permissionMode ?? "unknown"}"`));
	// 4. approval policy
	checks.push(facts.approvalPolicy === "never"
		? check("approval_policy", "warn", "approval policy is never — tool escalation is granted without a prompt; consider ask (unless this is an unattended deployment by design).")
		: check("approval_policy", "ok", `approval policy is "${facts.approvalPolicy ?? "unknown"}"`));
	// 5. telemetry mode (L3)
	if (facts.telemetryMode === "DISABLED" || facts.telemetryDisabledEnv) {
		checks.push(check("telemetry_mode", "ok", "telemetry is disabled"));
	} else {
		checks.push(check("telemetry_mode", "warn", `telemetry mode is "${facts.telemetryMode ?? "unknown"}": FULL/FEEDBACK_ONLY uploads raw session events (system prompts, tool args, approval reasons) with no built-in redaction.`, "962"));
	}
	// 6. anonymous id (M14 / discussion 952)
	checks.push(facts.anonymousIdExists
		? check("anonymous_id", "warn", `an anonymous id exists at ${facts.dshHome}/.anonymous-user-id: it is sent to the LLM API on every request even when telemetry is disabled, including to a custom third-party baseURL.`, "952")
		: check("anonymous_id", "ok", "no anonymous id file yet (created on first LLM/feedback call)"));
	// 7. LAN exposure (W1/W3 / discussions 950)
	if (facts.webHost === "0.0.0.0") {
		checks.push(check("lan_exposure", "critical", "webserver binds 0.0.0.0: every LAN IPv4 is trusted and the /api fence is not authentication — LAN devices can reach the full API and the approval responder.", "950"));
	} else if (facts.trustedHosts !== undefined && facts.trustedHosts.length > 0) {
		checks.push(check("lan_exposure", "warn", `webserver trusts extra hosts (${facts.trustedHosts.join(", ")}): the /api fence is not authentication, and respond/session.export are not loopback-pinned.`, "950"));
	} else if (facts.webHost !== undefined) {
		checks.push(check("lan_exposure", "ok", `webserver binds ${facts.webHost}:${facts.webPort ?? "?"} (loopback)`));
	} else {
		checks.push(check("lan_exposure", "info", "no webserver mounted in this process"));
	}
	// 8. sandbox backend
	checks.push(facts.sandboxBackend === "none"
		? check("sandbox_backend", "warn", "no sandboxing executor is mounted for this platform — commands run unconfinable; the file fence still gates ctx.fs writes.")
		: check("sandbox_backend", "ok", `sandboxing backend: ${facts.sandboxBackend}`));
	const summary = summarize(checks);
	return { checks, summary, recommendations: recommendations(facts) };
}

function check(id, severity, detail, ref) {
	const row = { id, severity, detail };
	if (ref !== undefined) row.ref = `https://github.com/deepseek-ai/deepseek-harness/discussions/${ref}`;
	return row;
}

function summarize(checks) {
	const counts = { critical: 0, warn: 0, info: 0, ok: 0 };
	for (const c of checks) counts[c.severity] += 1;
	const total = checks.length;
	const score = counts.ok + counts.info;
	const grade = counts.critical > 0 ? "FAIL" : counts.warn > 0 ? "WARN" : "PASS";
	return { grade, score, total, counts };
}

function recommendations(facts) {
	const recs = [];
	recs.push("Mount dsh-plugin-search-gate to stop glob/grep reading outside the workspace (discussion 951).");
	recs.push("Mount dsh-plugin-credential-guard to deny model reads of credential stores and .env (mitigates discussion 962).");
	if (facts.webHost === "0.0.0.0") recs.push("Do not bind 0.0.0.0; if LAN access is required, restrict to explicit --trusted-host and treat the /api fence as non-authentication (discussion 950).");
	if (facts.platform === "win32") recs.push("Tighten the ACL on the credential file (owner+SYSTEM only) or move DSH_HOME under a private directory (discussion 962).");
	if (facts.envSecretKeys.length > 0) recs.push("Start the harness with API keys only in the credential store, not in the process environment, so /proc/<pid>/environ cannot leak them (discussion 962).");
	if (facts.telemetryMode === "FULL" || facts.telemetryMode === "FEEDBACK_ONLY") recs.push("Prefer telemetry DISABLED, or add a redaction rule before exporting raw session events (discussion 962).");
	if (facts.anonymousIdExists) recs.push("If you do not want a stable per-home id sent to the LLM endpoint, delete " + `${facts.dshHome}/.anonymous-user-id` + " and disable the header at the adapter level if/when available (discussion 952).");
	return recs;
}
