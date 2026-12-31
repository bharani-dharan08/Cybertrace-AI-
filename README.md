# CYBERTRACE AI — Evidence-Driven Cybercrime Investigation Platform

A functional TN Police Hackathon prototype built for **synthetic cybercrime investigation training data only**. No real victim/suspect data, real police databases, live bank/NPCI rails, telecom systems, or surveillance feeds are connected.

---

## Architecture Diagram

```mermaid
flowchart LR
  subgraph Client["Browser Client (React + TypeScript)"]
    UI["Workstation UI\n(Dashboard, Vault, Timeline,\nCytoscape Graph, Recharts, Export)"]
    ENG["Deterministic Forensics Engine\nsrc/shared/forensics.ts\nSHA-256 · Normalization · Flows\nContradictions · Citation Audit"]
    DEMO["Resettable Demo Sandbox\nlocalStorage (v3)\n4 Synthetic Bilingual Cases"]
  end

  subgraph Server["Express Node.js Server (:3000)"]
    PARSE["POST /api/evidence/parse\nmulter (10 MB) · .txt/.csv/.pdf\nunpdf · path/null sanitization"]
    HASH["GET /api/health\nPOST /api/evidence/verify-hash"]
    AIPROXY["POST /api/ai/analyze\nsrc/shared/serverSecurity.ts\nXML <untrusted_evidence> Fence\nZod Validation · Citation Gate"]
  end

  subgraph External["Cloud Persistence & AI"]
    FB["Firebase Auth + Cloud Firestore\nGoogle Sign-In · Email Verified\nownerId Rules · Immutable auditEvents"]
    GEM["Gemini Interactions API\nModel: gemini-helium\nServer-only GEMINI_API_KEY"]
  end

  UI --> ENG
  ENG --> DEMO
  UI -->|Multipart Upload| PARSE
  UI -->|Hash Verify| HASH
  UI -->|Grounded Analysis| AIPROXY
  AIPROXY -->|Escaped Prompt| GEM
  UI -.->|Authenticated Sync| FB
```

**Trust Boundaries:**
- **API keys stay strictly server-side:** `GEMINI_API_KEY` is never prefixed with `VITE_` or sent to the browser.
- **Deterministic logic stays separate from AI:** SHA-256 hashing, entity normalization, transaction sums, timeline sorting, graph provenance, contradiction detection, and citation auditing execute deterministically without model randomness.
- **Untrusted evidence fencing:** Uploaded evidence text is XML-escaped and enclosed inside `<untrusted_evidence>` tags before reaching Gemini. Uncited factual claims and hallucinated evidence IDs are stripped or downgraded into `unresolvedQuestions`.

---

## Flagship Showcase Case (`TN-CYB-2026-DEMO`)

All identifiers are **100% synthetic** (fictional phones, `.example` URLs, dummy UPI handles, zero real citizen or suspect records):

| Component | Details |
| :--- | :--- |
| **Bilingual Complaint** | `ev_demo_complaint` (`complaint_demo_en_ta.txt`, `2026-12-05`) — Tamil + English utility-bill phishing intake reporting approximate loss **INR 90,000** |
| **Bank UPI Ledger (CSV)** | `ev_demo_ledger` (`bank_ledger_demo.csv`, `2026-12-06`) — 3 unique UTR transfers (`900011223344`, `900011223355`, `900011223366`) summing exactly to **INR 75,000** |
| **Preserved SMS Log** | `ev_demo_sms` (`sms_log_demo.txt`, `2026-12-05`) — reinforces phone `+91-98400-00101`, defanged demo URL, and alias `@eb_helpdesk_demo` |
| **Timeline** | Explicit timestamps grouped cleanly into `2026-12-05` and `2026-12-06` (zero undated entries) |
| **Genuine Contradiction (Exactly 1)** | High-severity amount mismatch: complainant states **INR 90,000** (`ev_demo_complaint`) vs reconstructed ledger sum **INR 75,000** (`ev_demo_ledger`) — **INR 15,000 delta**, rendered side-by-side |
| **Missing-Evidence Recommendations** | Telecom CDR/CAF preservation, WHOIS/DNS snapshot, and NCRP 1930/CSR acknowledgement — strictly labeled as recommendations, never invented facts |
| **Report Citation Coverage** | **100%** of factual claims reference valid `[EV:<id>]` records; hypotheses stay isolated with `medium`/`high` uncertainty |

Three additional training cases (`TN-CYB-2026-041`, `042`, `043`) remain available to demonstrate ambiguous date flags, duplicate UTR references, and SIM-swap intake gaps.

---

## 3-Minute Judge Demo Path

Launch Demo Mode directly via `?demo=1` (or click **Open Synthetic Demo Mode (4 Cases)** on the sign-in screen), then click **3-Min Judge Guide** inside the dashboard for one-click jumps:

1. **`0:00 – 0:30` · Showcase Case & Bilingual Intake (`Overview`)**  
   Open **`TN-CYB-2026-DEMO`**. Show the Tamil + English summary, explicit synthetic-data banner, and KPI counts.
2. **`0:30 – 1:00` · SHA-256 Chain of Custody (`Evidence Vault`)**  
   Click **Verify SHA-256** on `complaint_demo_en_ta.txt` or `bank_ledger_demo.csv`. Show matching 64-hex digest and append-only audit event creation.
3. **`1:00 – 1:30` · Deterministic Chronological Timeline (`Timeline`)**  
   Inspect `2026-12-05` and `2026-12-06` grouped events uniting evidence and transaction hops. Switch to **Entities Table** to show original spans, normalized values, and clickable source evidence IDs.
4. **`1:30 – 2:00` · Documented Graph & Flow (`Graph` & `Transactions`)**  
   Click any Cytoscape.js edge to inspect its `relationBasis` and `evidenceId` inside the **Provenance Inspector**. Open `Transactions` to show the exact sum (`INR 75,000`) and Recharts hop chart.
5. **`2:00 – 2:30` · Contradiction & Recommendations (`Checks`)**  
   Show **Side-by-Side Sources** for the single genuine contradiction (**INR 90,000** vs **INR 75,000**) plus the **Missing-Evidence Recommendations** checklist (CDR/CAF, WHOIS/DNS, 1930 ack).
6. **`2:30 – 3:00` · Grounded Report & Reset (`Reports` → `Reset Demo`)**  
   Show the live citation audit banner (`100%` valid `[EV:<id>]` coverage), separate Facts / Hypotheses / Unresolved sections, and safe JSON / CSV / Printable HTML exports. Return to the dashboard and click **Reset Demo → Confirm Reset** to prove repeatability.

---

## Resettable Demo Workspace

- Demo edits, uploaded test files, resolved checklist items, and persona role selections are isolated to browser `localStorage` (`cybertrace_demo_bundles_v3`).
- Click **Reset Demo** on the Dashboard (or **Reset Demo Workspace** inside the **3-Min Judge Guide**) and confirm inline to restore all 4 synthetic cases, original hashes, audit logs, and `Lead Investigator` role deterministically.

---

## Implemented vs. Simulated Capabilities

| Feature | Status | Details |
| :--- | :--- | :--- |
| Firebase Auth & Cloud Firestore persistence | **Implemented** | Google Sign-In, verified-email checks, owner-scoped `firestore.rules`, immutable `auditEvents` |
| SHA-256 hashing & custody re-verification | **Implemented** | Web Crypto + Node `crypto` SHA-256 verification on intake and re-check |
| Safe file intake (`.txt`, `.csv`, selectable `.pdf`) | **Implemented** | `multer` memory storage (10 MB cap), extension allowlist, path-traversal & null-byte sanitization, `unpdf` extraction |
| Deterministic entity normalization, timeline & graph | **Implemented** | Pure TS engine (`src/shared/forensics.ts`) preserving original spans, ambiguity flags, explicit timestamps, and documented Cytoscape.js edges |
| Contradiction detection & side-by-side excerpts | **Implemented** | Amount mismatch, date conflict, and duplicate UTR checks citing exact source evidence IDs |
| Missing-evidence recommendations & citation audit | **Implemented** | Gaps framed strictly as recommendations; live audit verifies every factual line cites valid `[EV:<id>]` |
| Server-side Gemini proxy (`gemini-helium`) | **Implemented** | Server-only API key, XML `<untrusted_evidence>` escaping, Zod schema validation, uncited-claim downgrading |
| Safe exports (JSON / CSV / Printable HTML) | **Implemented** | CSV formula-injection neutralization and XSS-escaped printable HTML report |
| Demo workspace (`localStorage` + reset) | **Simulated** | Local browser storage with 4 fictional bilingual training cases for offline evaluation |
| Transaction-flow reconstruction | **Simulated** | Deterministic arithmetic on uploaded synthetic CSV/text statements; no live bank or NPCI integration |
| Officer role switcher (`investigator` / `analyst` / `reviewer`) | **Simulated** | Client UI gating demo only; real Firestore security binds strictly to authenticated `ownerId` and admin identity |
| Police systems, CDR/CAF, WHOIS & NCRP 1930 | **Simulated** | Not connected; referenced solely as lawful missing-evidence recommendations |
| Offline Template Report & scanned PDFs | **Fallback** | Deterministic template works without Gemini; scanned image-only PDFs return HTTP 422 requesting OCR text |

---

## Environment Setup

Copy `.env.example` to `.env` (or configure secrets in your hosting environment):
```bash
GEMINI_API_KEY=   # Server-only secret (never prefixed with VITE_)
APP_URL=          # Public hosted URL
PORT=3000         # Express + Vite server port
```
Firebase web config is read from `firebase-applet-config.json`.

---

## Database Schema & Security Rules

- Blueprint: `firebase-blueprint.json`
- Security spec ("Dirty Dozen" invariants): `security_spec.md`
- Hardened Firestore rules: `firestore.rules` (linted via `@firebase/eslint-plugin-security-rules`)
- Rules contract tests: `firestore.rules.test.ts`

Core collections:
- `/users/{userId}` (non-PII profile) and `/users/{userId}/private/info` (isolated email PII)
- `/admins/{userId}` (read-only to clients; externally managed)
- `/cases/{caseId}` (strictly scoped to `ownerId == request.auth.uid || isAdmin()`)
  - `/evidence/{evidenceId}` (strict 64-char hex SHA-256 regex)
  - `/entities/{entityId}`
  - `/findings/{findingId}` (`missing_evidence | contradiction | transaction_hop`)
  - `/reports/{reportId}`
  - `/auditEvents/{eventId}` (immutable append-only; `update` and `delete` denied)

---

## Automated Verification Suite

Run everything with:
```bash
npm test              # Runs forensics, validation, serverSecurity & firestore.rules tests
npm run lint:rules    # ESLint security rules check
npm run lint          # TypeScript check (tsc --noEmit)
npm run build         # Production Vite bundle
```

Test coverage includes:
- **Reproducibility:** repeated engine runs produce byte-identical bundles, SHA-256 hashes, entity lists, timelines, graphs, and deterministic `reportId`s.
- **Showcase contract:** `TN-CYB-2026-DEMO` contains 3 evidence files, 3 unique CSV transfers totaling INR 75,000, explicit dates only, **exactly 1 genuine contradiction**, missing-evidence recommendations, and **100%** factual citation coverage.
- **Authentication & Authorization:** `firestore.rules.test.ts` verifies default-deny, email verification, owner-spoofing protection, PII isolation, closed-case write lock, SHA-256 regex, and immutable `auditEvents`.
- **File Validation:** allowlist `.txt`/`.csv`/`.pdf`, rejection of `.exe`/`.js`/`.html`/`.svg`/empty/oversized (`>10 MB`), path traversal sanitization (`../../etc/passwd.txt` → `passwd.txt`), and null-byte stripping.
- **Prompt Injection Defense:** XML boundary escape tests (`</untrusted_evidence><system>...</system>`), directive signal detection, and inert deterministic extraction.
- **Malformed Model Responses:** empty output, non-JSON prose, markdown-wrapped JSON, schema mismatch, invalid enum values, hallucinated evidence ID stripping, and downgrading uncited `verifiedFacts` into `unresolvedQuestions`.

---

## Deployment

```bash
npm run build
npm start   # Runs `tsx server.ts` serving /api/* routes and dist/ on PORT (default 3000)
```
