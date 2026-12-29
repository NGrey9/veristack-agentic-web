# VeriStack Agentic Security Mesh — Open Agentic Web Challenge (WAW MVP Profile 0.3)

**A portable, zero-dependency, browser-native multi-agent security auditor conforming to the Worldwide Agentic Web Minimum Viable Specification (MVP Profile 0.3).**

Runs a 5-agent security mesh (`security_orchestrator` + `mcp_firewall_agent` + `gha_ci_agent` + `pg_rls_agent` + `nextjs_edge_agent`) directly in any modern browser—zero server-side agent runtime, zero npm dependencies, pluggable BYOK inference (Mozilla Otari / OpenAI / OpenRouter) with instant offline deterministic fallback, explicit user consent gates for writes & peer origins, and native **OASIS SARIF 2.1.0** export.

---

## Conformance to Worldwide Agentic Web MVP Profile 0.3

| Tenet / Requirement | Implementation | File |
| --- | --- | --- |
| **Tenet 1: Portable Multi-Agent Representation** | Declarative data-only 5-agent JSON graph (`security_orchestrator` front agent + 4 specialist agents with JSON Schema inputs & deny-by-default `private_context_allowlist: []`) | `veristack_security_mesh.network.json` |
| **Public Site Manifest & Peer Policy** | Machine-readable index declaring `networks`, `front_man`, `hocon`, `llm_router` (Mozilla Otari BYOK), `peer_policy` (`default_action: "prompt"`, `private_context_default: "deny"`), and `links` | `agent-manifest.json`, `links.json` |
| **Tenet 2: Browser Execution, Consent & Budgets** | Zero-dependency ES Module browser runtime validating graphs before execution, enforcing depth/invocation/remote budgets, prompting explicit consent before write/export actions or peer-origin fetches (`credentials: "omit"`), and failing closed on exact network name mismatches | `runtime.mjs` |
| **Tenet 3: Pluggable Inference & Credential Boundary** | Works immediately offline in Deterministic Audit Mode OR with visitor-supplied BYOK key (Mozilla Otari / OpenAI / OpenRouter) stored in origin-scoped `localStorage` with 1-click deletion; key sent ONLY in `Authorization: Bearer` header to selected router with `redirect: "error"`, scrubbed from traces, and NEVER sent to peer sites | `runtime.mjs`, `app.mjs` |
| **Official Conformance Hooks (`data-agent-check`)** | Includes visible `data-agent-check="key"`, `data-agent-check="key-save"`, `data-agent-check="input"`, and `data-agent-check="send"` controls + `#ns-key`/`#ns-apply`/`#ns-input`/`#ns-send` IDs | `index.html` |

---

## Quick Start & Automated Verification (`0` `npm install` Needed)

```bash
# Run all 22 automated conformance, security & trust-boundary tests
npm test

# Serve locally on http://127.0.0.1:8080 (any static server works)
python -m http.server 8080
```

## License

MIT — Built by **Thanh Nhan Nguyen (VeriStack Studio / NhanNT Studio)** · https://ngrey9.github.io/nhannt-studio/
