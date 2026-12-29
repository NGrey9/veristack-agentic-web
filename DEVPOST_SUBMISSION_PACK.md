# Devpost Submission Pack — Open Agentic Web Challenge (`cognizant-agenticweb.devpost.com`)

**Verified Live Eligibility (`2026-12-29`):**
- **Deadline:** `January 11, 2027, 8:00 AM PST`
- **Entry Fee:** `$0.00`
- **Prize Pool:** **`$10,000` USD Cash** (`$5,000` 1st + `$1,500` Otari credits · `$3,000` 2nd + `$750` Otari credits · `$2,000` 3rd + `$500` Otari credits)
- **Viet Nam Eligibility:** **100% ELIGIBLE** — Official rules exclude only Brazil, Quebec, Russia, Crimea, Cuba, Iran, North Korea, and OFAC-sanctioned territories; open globally to individuals of legal age of majority.
- **Demo Video Rule:** Public YouTube video **under 2 minutes** narrated by the entrant in their own voice (no synthetic/AI voiceover!).

---

## 1. Devpost Project Metadata (Paste-Ready)

- **Project Title:** `VeriStack Agentic Security Mesh`
- **Tagline (<= 140 chars):** `Portable WAW MVP 0.3 browser multi-agent security auditor for MCP, GitHub Actions, Supabase RLS & Next.js with BYOK + SARIF 2.1.0.`
- **Built With:** `javascript, html5, css3, json-schema, sarif, mcp, mozilla-otari, web-standards`
- **Public Agentic Website URL (deploy via GitHub Pages):** `https://ngrey9.github.io/veristack-agentic-web/` (or `https://ngrey9.github.io/nhannt-studio/demos/veristack-agentic-web/`)
- **Public Manifest URL:** `<site-url>/agent-manifest.json`
- **Public Network Definition URL:** `<site-url>/veristack_security_mesh.network.json`

---

## 2. Devpost Story Description (Paste-Ready)

### Inspiration
Most developer security scanners either require sending proprietary code to a vendor cloud or installing sprawling npm dependency trees. At the same time, the emerging **Open Agentic Web** introduces brand-new browser trust boundaries: how can a visitor safely run a multi-agent security mesh directly in their browser, bring their own LLM router key (such as Mozilla Otari), compose peer agent networks across origins, and never leak a secret or run an unapproved write action?

### What It Does
**VeriStack Agentic Security Mesh** is a zero-dependency, 100% browser-native open agentic website conforming to the **Worldwide Agentic Web Minimum Viable Specification (MVP Profile 0.3)**:

1. **Portable 5-Agent Declarative Graph (`veristack_security_mesh.network.json`):** A front agent (`security_orchestrator`) delegates developer artifacts to four specialist agents (`mcp_firewall_agent`, `gha_ci_agent`, `pg_rls_agent`, `nextjs_edge_agent`) covering 20+ CWE-mapped security traps (MCP 2025-03-26 tool poisoning & DNS rebinding, GitHub Actions AI-agent script injection, missing PostgreSQL/Supabase Row Level Security, and Next.js App Router CVE-2025-29927 / unauthenticated Server Actions).
2. **Zero-Dependency Browser Runtime (`runtime.mjs`):** Validates `agent-manifest.json` and `.network.json` graphs before execution, runs deterministic offline security audits immediately with zero API key required, enforces hard execution budgets (`maxDepth: 4`, `maxInvocations: 12`, `maxRemoteCalls: 4`), and outputs native **OASIS SARIF 2.1.0**.
3. **Strict Trust Boundaries & Consent Gates:**
   - Explicit interactive consent modal before executing write/export actions (`export_sarif_report`) or contacting any cross-origin peer `agent-manifest.json`.
   - Cross-origin peer fetches enforce HTTPS, send `credentials: "omit"`, fail closed on exact network name mismatches, and apply a **deny-by-default private-context filter**.
   - **Pluggable BYOK Inference (Tenet 3):** Supports Mozilla Otari (`https://api.otari.ai/v1`), OpenAI, and OpenRouter via origin-scoped `localStorage` with 1-click key deletion; visitor keys are sent strictly in `Authorization: Bearer` to the selected router (`redirect: "error"`), scrubbed from all traces/errors, and never exposed to peer sites.

### How We Built It & Verification
- Pure ES Modules (`HTML5`, `CSS3`, `JavaScript`, `JSON`) — **zero external npm packages, zero external CDN requests**.
- Wired with Cognizant's official `data-agent-check` conformance hooks (`key`, `key-save`, `input`, `send`).
- Verified by **`22 / 22` automated unit & adversarial tests (`node --test`)** covering manifest/network validation, credential isolation, consent denial/approval, private-context deny-by-default filtering, peer-loader exact-match fail-closed behavior, and `{ toString: "boom" }` DoS safety, plus headless Chrome CDP verification (`0` console/page errors, `0px` horizontal overflow desktop `1440×900` & mobile `390×844`, WCAG 2.2 AAA contrast).

---

## 3. Exact 90-Second Human-Voice YouTube Demo Script (Under 2 Minutes!)

> **Recording Note for Thanh:** Record screen capture at `1080p` using OBS / Windows Snipping Tool + your own microphone (keep under `1:45`, strictly human voice, no synthetic voiceover!).

- **`0:00–0:15` (Hook & WAW MVP 0.3 Conformance):** Show the live VeriStack Agentic Security Mesh page. Point to the top-right `WAW 0.3: PASS (5 AGENTS)` badge and click `agent-manifest.json` + `veristack_security_mesh.network.json` to show the pure declarative 5-agent JSON graph and `peer_policy`.
- **`0:15–0:45` (Live Browser Multi-Agent Audit):** Click `"Sample: MCP Tool Poisoning"` -> `"Run Multi-Agent Audit"`. Point out how `security_orchestrator` delegates to `mcp_firewall_agent` directly in the browser with zero server runtime, catching `MCP001`, `MCP002`, `MCP007`, and `MCP008` in milliseconds. Switch to `"Sample: Missing Supabase RLS"` or `"Sample: Next.js CVE-2025-29927"` and run again to show instant specialist routing and live delegation trace.
- **`0:45–1:05` (Explicit Consent & SARIF 2.1.0 Export):** Click `"Export SARIF 2.1.0"` -> show the explicit WAW 0.3 Consent Dialog displaying destination + arguments -> click `"Approve Once"` to download the OASIS SARIF 2.1.0 report.
- **`1:05–1:25` (BYOK Router & Peer Origin Trust Boundary):** Point to the Pluggable BYOK Router panel (Mozilla Otari `https://api.otari.ai/v1`, 1-click `"Delete Stored Key"`). Click `"Inspect & Load Peer Network"` to show the Peer Consent Dialog explicitly stating `credentials: "omit"` and that caller BYOK keys are never sent to peer sites.
- **`1:25–1:35` (Wrap):** Show `22/22` passing automated tests in terminal. "Everything is MIT open-source, zero dependencies, and ready to compose across the Open Agentic Web. Thanks for watching!"
