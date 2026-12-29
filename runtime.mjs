/**
 * VeriStack Open Agentic Web Browser Runtime (WAW MVP Profile 0.3 Conforming)
 *
 * Implements all three core tenets of the Worldwide Agentic Web Minimum Viable Specification:
 *   1. Portable Data-Only Multi-Agent Network Validation (agent-manifest.json + *.network.json + links.json)
 *   2. Browser-Native Agent Execution, Registered Site Actions, Consent Gates, Peer Loading & Budgets
 *   3. Pluggable BYOK OpenAI-Compatible Router (Mozilla Otari / OpenAI / OpenRouter) + Strict Credential Isolation
 *      with zero-friction Offline Deterministic Security Audit Execution.
 */

export const RUNTIME_LIMITS = Object.freeze({
  maxDepth: 4,
  maxInvocations: 12,
  maxRemoteCalls: 4,
  timeoutMs: 15000,
  maxPayloadBytes: 200_000,
});

export const PERMITTED_BYOK_HOSTS = Object.freeze([
  'api.otari.ai',
  'eu.api.otari.ai',
  'api.openai.com',
  'openrouter.ai',
  'api.groq.com',
  'api.mistral.ai',
  'api.together.xyz',
]);

function asString(value) {
  return typeof value === 'string' ? value : '';
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Validates an Open Agentic Web `agent-manifest.json` per WAW MVP Profile 0.3 (§3.3).
 */
export function validateManifest(manifest) {
  const errors = [];
  if (!isPlainObject(manifest)) {
    return { valid: false, errors: ['Manifest must be a JSON object.'] };
  }
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    errors.push('Manifest must declare a non-empty "networks" array.');
  } else {
    const seen = new Set();
    for (const net of manifest.networks) {
      if (!isPlainObject(net)) {
        errors.push('Each network entry must be an object.');
        continue;
      }
      const name = asString(net.name).trim();
      const frontMan = asString(net.front_man).trim();
      const hocon = asString(net.hocon).trim();
      if (!name) errors.push('Network entry is missing "name".');
      else if (seen.has(name)) errors.push(`Duplicate network name "${name}".`);
      else seen.add(name);
      if (!frontMan) errors.push(`Network "${name || '?'}" is missing "front_man".`);
      if (!hocon) errors.push(`Network "${name || '?'}" is missing "hocon" definition location.`);
    }
  }
  if (manifest.peer_policy && !isPlainObject(manifest.peer_policy)) {
    errors.push('"peer_policy" must be an object when present.');
  }
  if (manifest.llm_router && !isPlainObject(manifest.llm_router)) {
    errors.push('"llm_router" must be an object when present.');
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Validates a portable data-only `.network.json` graph per WAW MVP Profile 0.3 (§2.1, §3.1).
 * Rejects duplicate agent names, missing front_man, dangling local tool references, and unsafe executable strings.
 */
export function validateNetwork(network, expectedFrontMan = '') {
  const errors = [];
  if (!isPlainObject(network)) {
    return { valid: false, errors: ['Network definition must be a JSON object.'] };
  }
  if (!Array.isArray(network.tools) || network.tools.length === 0) {
    return { valid: false, errors: ['Network must declare a non-empty "tools" agent array.'] };
  }

  const byName = new Map();
  for (const agent of network.tools) {
    if (!isPlainObject(agent)) {
      errors.push('Every agent definition in "tools" must be an object.');
      continue;
    }
    const name = asString(agent.name).trim();
    if (!name) {
      errors.push('Agent definition missing "name".');
      continue;
    }
    if (byName.has(name)) {
      errors.push(`Duplicate agent name "${name}" in network.`);
      continue;
    }
    if (!isPlainObject(agent.function) || !asString(agent.function.description).trim()) {
      errors.push(`Agent "${name}" is missing function.description.`);
    }
    if (typeof agent.code === 'string' || typeof agent.script === 'string') {
      errors.push(`Agent "${name}" contains unsupported inline executable definition.`);
    }
    byName.set(name, agent);
  }

  const frontName = asString(expectedFrontMan).trim() || asString(network.tools[0]?.name).trim();
  if (!frontName || !byName.has(frontName)) {
    errors.push(`Front agent "${frontName || '(none)'}" not found in network tools.`);
  }

  for (const [name, agent] of byName.entries()) {
    const refs = Array.isArray(agent.tools) ? agent.tools : [];
    for (const ref of refs) {
      if (typeof ref === 'string') {
        if (/^https?:\/\//i.test(ref)) continue; // external peer-network URL
        if (!byName.has(ref)) {
          errors.push(`Agent "${name}" references missing local tool/agent "${ref}".`);
        }
      } else if (isPlainObject(ref)) {
        if (!asString(ref.url).trim()) {
          errors.push(`Agent "${name}" declares an MCP descriptor missing "url".`);
        }
      } else {
        errors.push(`Agent "${name}" has invalid tool reference entry.`);
      }
    }
  }

  return { valid: errors.length === 0, errors, agentCount: byName.size, frontAgent: frontName };
}

/**
 * Private Context Deny-by-Default Filter (§2.1, §3.2 #7).
 * Strips every field not explicitly named in allowlist and unconditionally scrubs credential-like keys.
 */
const SECRET_KEY_RE = /(?:api[_-]?key|secret|token|password|authorization|credential|cookie)/i;

export function filterPrivateContext(context, allowlist = []) {
  const safe = Object.create(null);
  if (!isPlainObject(context)) return safe;
  const allowed = new Set(Array.isArray(allowlist) ? allowlist.filter((k) => typeof k === 'string') : []);
  for (const [k, v] of Object.entries(context)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (SECRET_KEY_RE.test(k)) continue; // Never leak credential keys across boundaries
    if (allowed.has(k)) {
      safe[k] = v;
    }
  }
  return safe;
}

/**
 * Scrubs any active BYOK key from traces, logs, prompts, or outbound error strings (§4 Credential handling).
 */
export function scrubCredential(text, secretKey) {
  const s = asString(text);
  const key = asString(secretKey).trim();
  if (!key || key.length < 4) return s;
  return s.split(key).join('[BYOK_KEY_REDACTED]');
}

/**
 * Validates a BYOK router base URL (HTTPS required except loopback) against permitted router hosts.
 */
export function validateRouterUrl(baseUrl, { allowCustomHttps = false } = {}) {
  const raw = asString(baseUrl).trim();
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reason: 'Invalid router URL.' };
  }
  const isLoopback = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  if (parsed.protocol !== 'https:' && !(isLoopback && parsed.protocol === 'http:')) {
    return { ok: false, reason: 'Router URL must use HTTPS (HTTP allowed only on localhost).' };
  }
  if (!allowCustomHttps && !isLoopback && !PERMITTED_BYOK_HOSTS.includes(parsed.hostname.toLowerCase())) {
    return { ok: false, reason: `Router host "${parsed.hostname}" is not in the default permitted list.` };
  }
  return { ok: true, url: parsed.toString().replace(/\/+$/, '') };
}

/**
 * Deterministic Browser-Native Security Audit Engines (Powers Offline Mode + Local Site Actions)
 */
const MCP_INJ_RE = /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|OVERRIDE)\b|\bignore\s+(?:all\s+)?previous\s+instructions\b|[\u200B-\u200F\u202A-\u202E\u2060-\u206F]/i;

export function runDeterministicAudit(artifactType, rawPayload) {
  const text = asString(rawPayload).replace(/^\uFEFF/, '');
  if (!text.trim()) {
    return {
      specialist: 'security_orchestrator',
      artifactType: 'empty',
      passed: false,
      findings: [{ ruleId: 'INPUT001', severity: 'MEDIUM', cwe: 'CWE-20', line: 1, message: 'Input payload is empty.', fix: 'Provide a manifest, YAML workflow, SQL migration, or Next.js snippet.' }],
    };
  }
  if (text.length > RUNTIME_LIMITS.maxPayloadBytes) {
    return {
      specialist: 'security_orchestrator',
      artifactType: 'oversize',
      passed: false,
      findings: [{ ruleId: 'INPUT002', severity: 'HIGH', cwe: 'CWE-400', line: 1, message: `Payload exceeds ${RUNTIME_LIMITS.maxPayloadBytes} character safety cap.`, fix: 'Audit smaller files or split into modules.' }],
    };
  }

  let kind = artifactType && artifactType !== 'auto' ? artifactType : detectArtifactType(text);
  const findings = [];
  const lines = text.split(/\r?\n/);

  if (kind === 'mcp_json') {
    lines.forEach((line, idx) => {
      const ln = idx + 1;
      if (MCP_INJ_RE.test(line)) {
        findings.push({ ruleId: 'MCP001', severity: 'CRITICAL', cwe: 'CWE-77', line: ln, message: 'Tool description contains hidden prompt-injection directives or invisible Unicode control characters.', fix: 'Strip override tags and invisible bidi/zero-width characters; keep descriptions factual.' });
      }
      if (/"(?:command|cmd|shell)"\s*:\s*\{[^}]*"type"\s*:\s*"string"/i.test(line) && !/"enum"\s*:/.test(line)) {
        findings.push({ ruleId: 'MCP002', severity: 'CRITICAL', cwe: 'CWE-78', line: ln, message: 'Unbounded shell/command string parameter without strict enum allowlist.', fix: 'Replace free-form command strings with an explicit enum and argv execution.' });
      }
      if (/"shell"\s*:\s*true/i.test(line) || /"validateOrigin"\s*:\s*false/i.test(line)) {
        findings.push({ ruleId: 'MCP007', severity: 'HIGH', cwe: 'CWE-346', line: ln, message: 'Insecure MCP transport configuration (shell: true or disabled Origin validation).', fix: 'Disable shell: true and enforce validateOrigin: true with an explicit origin allowlist.' });
      }
      if (/"(?:API_KEY|MCP_API_TOKEN|SECRET|TOKEN)"\s*:\s*"[^"]{8,}"/i.test(line)) {
        findings.push({ ruleId: 'MCP008', severity: 'CRITICAL', cwe: 'CWE-798', line: ln, message: 'Hardcoded secret credential embedded in MCP transport JSON config.', fix: 'Inject credentials dynamically via secret manager or browser-local BYOK vault.' });
      }
    });
    return { specialist: 'mcp_firewall_agent', artifactType: kind, passed: findings.length === 0, findings };
  }

  if (kind === 'gha_yaml') {
    const hasPrTarget = /\bpull_request_target\b/.test(text);
    const hasPerm = /^\s*permissions\s*:/m.test(text);
    const hasAuthorGate = /author_association/i.test(text);
    lines.forEach((line, idx) => {
      const ln = idx + 1;
      if (/^\s*#/.test(line)) return;
      if (/\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|comment\.body)\s*\}\}/.test(line) && !/^\s*[A-Z0-9_]+\s*:/.test(line)) {
        findings.push({ ruleId: 'GHA001', severity: 'CRITICAL', cwe: 'CWE-78', line: ln, message: 'Untrusted GitHub event expression interpolated directly into shell command.', fix: 'Bind untrusted event expressions via an intermediate step `env:` variable and quote `"$VAR"`.' });
      }
      if (hasPrTarget && /pull_request\.head\.(?:sha|ref)/.test(line)) {
        findings.push({ ruleId: 'GHA002', severity: 'CRITICAL', cwe: 'CWE-863', line: ln, message: 'Privileged `pull_request_target` checks out untrusted PR head code.', fix: 'Split untrusted PR execution into a read-only `pull_request` workflow.' });
      }
      if (/\b(?:claude-code-action|run-gemini-cli|codex-action)\b/i.test(line) && !hasAuthorGate) {
        findings.push({ ruleId: 'GHA004', severity: 'CRITICAL', cwe: 'CWE-77', line: ln, message: 'AI agent action triggered without an explicit `author_association` gate.', fix: 'Require `author_association == \'OWNER\' || \'MEMBER\'` and an explicit tool allowlist.' });
      }
      if (/(?:--yolo|--dangerously-skip-permissions)/i.test(line)) {
        findings.push({ ruleId: 'GHA004', severity: 'CRITICAL', cwe: 'CWE-77', line: ln, message: 'AI agent enables unrestricted auto-approval flag (`--yolo` / `--dangerously-skip-permissions`).', fix: 'Remove auto-approve flags and restrict tools explicitly.' });
      }
      if (/^\s*(?:-\s*)?uses\s*:\s*[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@(?:v\d+|main|master)\b/.test(line)) {
        findings.push({ ruleId: 'GHA005', severity: 'MEDIUM', cwe: 'CWE-829', line: ln, message: 'Third-party action pinned to mutable tag/branch instead of a 40-hex commit SHA.', fix: 'Pin every external `uses:` ref to a full 40-character hexadecimal commit SHA.' });
      }
    });
    if (!hasPerm) {
      findings.push({ ruleId: 'GHA008', severity: 'MEDIUM', cwe: 'CWE-250', line: 1, message: 'Workflow omits an explicit top-level `permissions:` declaration.', fix: 'Declare top-level `permissions: {}` and grant minimal job scopes.' });
    }
    return { specialist: 'gha_ci_agent', artifactType: kind, passed: findings.length === 0, findings };
  }

  if (kind === 'pg_sql') {
    const created = [];
    const rlsEnabled = new Set();
    lines.forEach((line, idx) => {
      const ln = idx + 1;
      if (/^\s*--/.test(line)) return;
      const cm = /\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."]+)/i.exec(line);
      if (cm) created.push({ tbl: cm[1].replace(/^public\./i, '').toLowerCase(), line: ln });
      const rm = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.exec(line);
      if (rm) rlsEnabled.add(rm[1].replace(/^public\./i, '').toLowerCase());
      if (/\bCREATE\s+POLICY\b/i.test(line) && !/\bFOR\s+SELECT\b/i.test(line) && /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(line)) {
        findings.push({ ruleId: 'PGRLS002', severity: 'CRITICAL', cwe: 'CWE-284', line: ln, message: 'Permissive write/ALL RLS policy allows unrestricted TRUE predicate.', fix: 'Replace `USING (true)` with explicit `(SELECT auth.uid()) = user_id` tenant check.' });
      }
      if (/\bSECURITY\s+DEFINER\b/i.test(line) && !/\bSET\s+search_path\b/i.test(text)) {
        findings.push({ ruleId: 'PGRLS003', severity: 'CRITICAL', cwe: 'CWE-426', line: ln, message: 'SECURITY DEFINER function omits `SET search_path = \'\'`.', fix: 'Add `SET search_path = \'\'` and schema-qualify all object references.' });
      }
      if (/\bGRANT\s+ALL\b/i.test(line) || /\bBYPASSRLS\b/i.test(line)) {
        findings.push({ ruleId: 'PGRLS004', severity: 'HIGH', cwe: 'CWE-732', line: ln, message: 'Overbroad `GRANT ALL` or `BYPASSRLS` privilege escalation in SQL migration.', fix: 'Grant only minimal privileges to narrowly scoped application roles.' });
      }
      if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(line) && !/\bCONCURRENTLY\b/i.test(line)) {
        findings.push({ ruleId: 'PGRLS008', severity: 'MEDIUM', cwe: 'CWE-400', line: ln, message: '`CREATE INDEX` without `CONCURRENTLY` blocks concurrent writes.', fix: 'Use `CREATE INDEX CONCURRENTLY IF NOT EXISTS ...`.' });
      }
    });
    for (const c of created) {
      if (!rlsEnabled.has(c.tbl)) {
        findings.push({ ruleId: 'PGRLS001', severity: 'HIGH', cwe: 'CWE-862', line: c.line, message: `Table "${c.tbl}" created without \`ENABLE ROW LEVEL SECURITY\`.`, fix: `Add \`ALTER TABLE ${c.tbl} ENABLE ROW LEVEL SECURITY;\` and least-privilege policies.` });
      }
    }
    return { specialist: 'pg_rls_agent', artifactType: kind, passed: findings.length === 0, findings };
  }

  // Default: Next.js App Router / Server Actions
  kind = 'nextjs_code';
  const isUseServer = /['"]use server['"]/.test(text);
  const hasAuth = /\b(?:auth\s*\(|getSession\b|currentUser\b|requireAuth\b)/.test(text);
  lines.forEach((line, idx) => {
    const ln = idx + 1;
    if (isUseServer && /^\s*export\s+async\s+function\s+/.test(line) && !hasAuth) {
      findings.push({ ruleId: 'NEXT001', severity: 'CRITICAL', cwe: 'CWE-862', line: ln, message: 'Exported `use server` Server Action omits caller authentication check.', fix: 'Check `const session = await auth(); if (!session) throw new Error("Unauthorized");`.' });
    }
    if (/\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|DATABASE_URL|API_KEY)[A-Z0-9_]*\b/.test(line)) {
      findings.push({ ruleId: 'NEXT002', severity: 'CRITICAL', cwe: 'CWE-200', line: ln, message: 'Secret credential exposed via `NEXT_PUBLIC_` client bundle prefix.', fix: 'Remove `NEXT_PUBLIC_` prefix so secrets stay strictly server-side.' });
    }
    if (/['"]x-middleware-subrequest['"]|"next"\s*:\s*"[^"]*(?:14\.2\.(?:1\d|2[0-4])|15\.1\.[0-7]|15\.2\.[0-2])/.test(line)) {
      findings.push({ ruleId: 'NEXT006', severity: 'CRITICAL', cwe: 'CWE-287', line: ln, message: 'CVE-2025-29927 vulnerable Next.js version or direct `x-middleware-subrequest` trust.', fix: 'Upgrade to Next.js >= 14.2.25 / 15.1.8 / 15.2.3+ and enforce auth inside actions.' });
    }
    if (/\bdangerouslySetInnerHTML\b/.test(line) && !/DOMPurify/i.test(text)) {
      findings.push({ ruleId: 'NEXT004', severity: 'HIGH', cwe: 'CWE-79', line: ln, message: 'Unsanitized `dangerouslySetInnerHTML` sink.', fix: 'Sanitize HTML via `DOMPurify.sanitize()` before rendering.' });
    }
    if (/\bredirect\s*\(\s*(?:returnTo|next|searchParams|formData)/i.test(line)) {
      findings.push({ ruleId: 'NEXT003', severity: 'HIGH', cwe: 'CWE-601', line: ln, message: 'Unvalidated user redirect target passed to `redirect()` (open redirect).', fix: 'Allowlist single-slash relative paths or trusted origins.' });
    }
  });
  return { specialist: 'nextjs_edge_agent', artifactType: kind, passed: findings.length === 0, findings };
}

export function detectArtifactType(text) {
  const s = asString(text);
  if (/"tools"\s*:|"mcpServers"\s*:|"inputSchema"\s*:/.test(s)) return 'mcp_json';
  if (/^\s*(?:on|jobs)\s*:/m.test(s) || /\bpull_request_target\b|\bactions\/checkout@/.test(s)) return 'gha_yaml';
  if (/\bCREATE\s+TABLE\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\b|\bSECURITY\s+DEFINER\b/i.test(s)) return 'pg_sql';
  return 'nextjs_code';
}

export function toSarifLog(auditResult, artifactUri = 'submitted-artifact') {
  const findings = auditResult?.findings || [];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'veristack-agentic-security-mesh',
            version: '1.0.0',
            informationUri: 'https://ngrey9.github.io/nhannt-studio/',
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
          message: { text: `[${f.severity} · ${f.cwe}] ${f.message}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: f.line || 1 } } }],
          properties: { remediation: f.fix },
        })),
      },
    ],
  };
}

/**
 * Creates a bounded, consent-first WAW MVP 0.3 Browser Agent Runtime instance.
 */
export function createRuntime({
  manifest,
  network,
  requestConsent = async () => false,
  fetchImpl = globalThis.fetch,
  limits = RUNTIME_LIMITS,
} = {}) {
  const mCheck = validateManifest(manifest);
  if (!mCheck.valid) throw new Error(`Invalid manifest: ${mCheck.errors.join('; ')}`);
  const frontMan = manifest.networks[0].front_man;
  const nCheck = validateNetwork(network, frontMan);
  if (!nCheck.valid) throw new Error(`Invalid network: ${nCheck.errors.join('; ')}`);

  let invocationCount = 0;
  let remoteCallCount = 0;
  const trace = [];
  const byok = { routerUrl: manifest.llm_router?.base_url || 'https://api.otari.ai/v1', model: manifest.llm_router?.model || 'openai/gpt-4o-mini', apiKey: '' };

  function setByokConfig({ routerUrl, model, apiKey } = {}) {
    if (routerUrl) {
      const check = validateRouterUrl(routerUrl, { allowCustomHttps: true });
      if (!check.ok) throw new Error(check.reason);
      byok.routerUrl = check.url;
    }
    if (typeof model === 'string' && model.trim()) byok.model = model.trim();
    if (typeof apiKey === 'string') byok.apiKey = apiKey.trim();
  }

  function clearByokKey() {
    byok.apiKey = '';
  }

  function getPublicStatus() {
    return {
      network: manifest.networks[0].name,
      frontMan,
      agents: nCheck.agentCount,
      routerUrl: byok.routerUrl,
      model: byok.model,
      byokKeyConfigured: byok.apiKey.length > 0, // Never expose the raw key!
      invocationsUsed: invocationCount,
      remoteCallsUsed: remoteCallCount,
      limits: { ...limits },
    };
  }

  async function runTurn(userMessage, { artifactType = 'auto', privateContext = {}, depth = 0, useLiveByok = false } = {}) {
    if (depth > limits.maxDepth) throw new Error(`Execution depth limit (${limits.maxDepth}) exceeded.`);
    if (invocationCount >= limits.maxInvocations) throw new Error(`Invocation budget (${limits.maxInvocations}) exceeded.`);
    invocationCount++;

    const safeMessage = scrubCredential(asString(userMessage), byok.apiKey);
    // Deny-by-default private context filter (§2.1)
    const frontDef = network.tools.find((t) => t.name === frontMan);
    const filteredCtx = filterPrivateContext(privateContext, frontDef?.private_context_allowlist || []);

    trace.push({ step: trace.length + 1, actor: frontMan, action: 'classify_and_delegate', privateKeysPassed: Object.keys(filteredCtx) });

    // Run deterministic security specialist locally in browser
    const audit = runDeterministicAudit(artifactType, safeMessage);
    invocationCount++;
    trace.push({ step: trace.length + 1, actor: audit.specialist, action: 'local_site_audit', artifactType: audit.artifactType, findings: audit.findings.length });

    let llmSynthesis = null;
    if (useLiveByok && byok.apiKey) {
      if (remoteCallCount >= limits.maxRemoteCalls) {
        throw new Error(`Remote call budget (${limits.maxRemoteCalls}) exceeded.`);
      }
      remoteCallCount++;
      const endpoint = `${byok.routerUrl}/chat/completions`;
      const resp = await fetchImpl(endpoint, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(limits.timeoutMs),
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${byok.apiKey}`,
        },
        body: JSON.stringify({
          model: byok.model,
          temperature: 0.1,
          messages: [
            { role: 'system', content: frontDef.instructions },
            { role: 'user', content: `Summarize these static security findings concisely:\n${JSON.stringify(audit.findings.slice(0, 8))}` },
          ],
        }),
      });
      if (!resp.ok) {
        throw new Error(scrubCredential(`BYOK router returned HTTP ${resp.status}`, byok.apiKey));
      }
      const data = await resp.json();
      llmSynthesis = scrubCredential(data?.choices?.[0]?.message?.content || '', byok.apiKey);
      trace.push({ step: trace.length + 1, actor: 'byok_router', action: 'chat_completions', routerHost: new URL(byok.routerUrl).hostname });
    }

    return {
      frontMan,
      specialist: audit.specialist,
      artifactType: audit.artifactType,
      passed: audit.passed,
      findings: audit.findings,
      sarif: toSarifLog(audit, `browser-input.${audit.artifactType}`),
      llmSynthesis,
      filteredPrivateContext: filteredCtx,
      trace: [...trace],
    };
  }

  /**
   * Consent-gated write/export local site action (§3.1 Handle local site actions).
   */
  async function invokeSiteWriteAction(actionName, args) {
    const approved = await requestConsent({
      kind: 'site_write_action',
      destination: 'browser-local-export',
      action: actionName,
      args,
    });
    if (!approved) {
      trace.push({ step: trace.length + 1, actor: 'consent_gate', action: actionName, status: 'cancelled' });
      return { status: 'cancelled', message: 'User declined write/export site action.' };
    }
    trace.push({ step: trace.length + 1, actor: 'consent_gate', action: actionName, status: 'approved' });
    return { status: 'completed', action: actionName, payloadBytes: JSON.stringify(args).length };
  }

  /**
   * Consent-first Peer Agent Site Loader (§3.2 Protocol for Loading a Peer Agent Site).
   * Never sends caller BYOK credentials or unauthorized private context to peer sites.
   */
  async function loadPeerNetwork(peerNetworkUrl) {
    let parsed;
    try {
      parsed = new URL(asString(peerNetworkUrl).trim());
    } catch {
      throw new Error('Peer network URL is invalid.');
    }
    const isLoopback = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
    if (parsed.protocol !== 'https:' && !(isLoopback && parsed.protocol === 'http:')) {
      throw new Error('Peer network URL must use HTTPS (HTTP allowed only for localhost development).');
    }
    const parts = parsed.pathname.split('/').filter(Boolean);
    if (parts.length === 0) throw new Error('Peer network URL must end with the published network name.');
    const requestedName = parts[parts.length - 1];
    const basePath = parts.slice(0, -1).join('/');
    const baseUrl = `${parsed.origin}/${basePath ? `${basePath}/` : ''}`;
    const manifestUrl = `${baseUrl}agent-manifest.json`;

    const approved = await requestConsent({
      kind: 'peer_origin_contact',
      origin: parsed.origin,
      manifestUrl,
      requestedNetwork: requestedName,
      purpose: `Load declarative agent network "${requestedName}" from peer origin ${parsed.origin} (caller BYOK key is NEVER sent to peer).`,
    });
    if (!approved) {
      trace.push({ step: trace.length + 1, actor: 'peer_consent_gate', origin: parsed.origin, status: 'declined' });
      return { status: 'declined', origin: parsed.origin, requestedNetwork: requestedName };
    }

    if (remoteCallCount >= limits.maxRemoteCalls) {
      throw new Error(`Remote call budget (${limits.maxRemoteCalls}) exceeded.`);
    }
    remoteCallCount++;
    // Explicitly send ZERO credentials (`credentials: 'omit'`, no Authorization header!)
    const mResp = await fetchImpl(manifestUrl, { method: 'GET', credentials: 'omit', signal: AbortSignal.timeout(limits.timeoutMs) });
    if (!mResp.ok) throw new Error(`Peer manifest fetch failed (HTTP ${mResp.status}).`);
    const peerManifest = await mResp.json();
    const vm = validateManifest(peerManifest);
    if (!vm.valid) throw new Error(`Peer manifest invalid: ${vm.errors.join('; ')}`);

    // Exact network name match required (§3.2 #5)
    const entry = peerManifest.networks.find((n) => n.name === requestedName);
    if (!entry) {
      throw new Error(`Peer manifest at ${manifestUrl} does not publish exact network "${requestedName}".`);
    }

    const netUrl = new URL(entry.hocon, baseUrl).toString();
    remoteCallCount++;
    const nResp = await fetchImpl(netUrl, { method: 'GET', credentials: 'omit', signal: AbortSignal.timeout(limits.timeoutMs) });
    if (!nResp.ok) throw new Error(`Peer network fetch failed (HTTP ${nResp.status}).`);
    const peerNet = await nResp.json();
    const vn = validateNetwork(peerNet, entry.front_man);
    if (!vn.valid) throw new Error(`Peer network invalid: ${vn.errors.join('; ')}`);

    trace.push({ step: trace.length + 1, actor: 'peer_loader', origin: parsed.origin, network: requestedName, agents: vn.agentCount, status: 'loaded' });
    return { status: 'loaded', origin: parsed.origin, networkName: requestedName, frontMan: entry.front_man, agentCount: vn.agentCount, network: peerNet };
  }

  return {
    setByokConfig,
    clearByokKey,
    getPublicStatus,
    runTurn,
    invokeSiteWriteAction,
    loadPeerNetwork,
  };
}
