import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  Layers,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { WorkspaceTab } from './CaseWorkspace';

interface JudgeDemoModalProps {
  open: boolean;
  onClose: () => void;
  isDemoMode: boolean;
  geminiConfigured: boolean;
  onJumpToShowcase: (tab: WorkspaceTab) => void;
  onResetDemo: () => Promise<void>;
}

type ModalTab = 'script' | 'capabilities' | 'architecture';

interface DemoStep {
  time: string;
  title: string;
  action: string;
  expected: string;
  tab: WorkspaceTab;
  buttonLabel: string;
}

const DEMO_STEPS: DemoStep[] = [
  {
    time: '0:00 – 0:30',
    title: 'Showcase Case & Bilingual Intake',
    action: 'Open TN-CYB-2026-DEMO and show the Tamil + English synthetic complaint summary with explicit training-data labels.',
    expected: 'Zero real citizen data; deterministic KPI counts match vaulted files.',
    tab: 'overview',
    buttonLabel: 'Open Overview',
  },
  {
    time: '0:30 – 1:00',
    title: 'SHA-256 Evidence Vault & Audit Trail',
    action: 'Click "Verify SHA-256" on complaint_demo_en_ta.txt or bank_ledger_demo.csv.',
    expected: 'Digest matches server & browser SHA-256 and appends an immutable audit event.',
    tab: 'vault',
    buttonLabel: 'Jump to Vault',
  },
  {
    time: '1:00 – 1:30',
    title: 'Deterministic Chronological Timeline',
    action: 'Inspect 2026-12-05 and 2026-12-06 event groups uniting evidence items and transaction hops.',
    expected: 'Explicit timestamps only; toggle "Entities Table" to verify original spans and normalized values.',
    tab: 'timeline',
    buttonLabel: 'Jump to Timeline',
  },
  {
    time: '1:30 – 2:00',
    title: 'Documented Graph & Flow Reconstruction',
    action: 'Click a transfer edge or entity node inside Cytoscape.js Provenance Inspector.',
    expected: 'Every edge cites an exact Evidence ID; 3 CSV hops sum exactly to INR 75,000.',
    tab: 'graph',
    buttonLabel: 'Jump to Graph',
  },
  {
    time: '2:00 – 2:30',
    title: '1 Genuine Contradiction & Recommendations',
    action: 'Inspect Side-by-Side Sources for the INR 90,000 vs INR 75,000 amount discrepancy.',
    expected: 'Exactly 1 high-severity contradiction (INR 15,000 delta) + CDR/WHOIS/1930 recommendations.',
    tab: 'checks',
    buttonLabel: 'Jump to Checks',
  },
  {
    time: '2:30 – 3:00',
    title: 'Citation-Grounded Report & Export',
    action: 'Check the live citation audit banner and separate Facts / Hypotheses / Unresolved sections.',
    expected: '100% of factual claims reference valid [EV:<id>] records; export JSON/CSV/HTML safely.',
    tab: 'reports',
    buttonLabel: 'Jump to Reports',
  },
];

interface CapabilityRow {
  feature: string;
  status: 'Implemented' | 'Simulated' | 'Fallback';
  notes: string;
}

const CAPABILITY_ROWS: CapabilityRow[] = [
  {
    feature: 'Firebase Auth & Cloud Firestore Storage',
    status: 'Implemented',
    notes: 'Google Sign-In + owner-scoped Firestore security rules (firestore.rules) with verified-email enforcement and immutable auditEvents.',
  },
  {
    feature: 'SHA-256 Hashing & File Upload Validation',
    status: 'Implemented',
    notes: 'Real Web Crypto & Node crypto SHA-256 digests; server-side multer memory parsing for .txt, .csv, and selectable .pdf (unpdf) with 10 MB cap.',
  },
  {
    feature: 'Entity Normalization, Timeline & Graph',
    status: 'Implemented',
    notes: 'Pure deterministic TypeScript engine (src/shared/forensics.ts) preserves raw spans, flags ambiguities, builds timelines from explicit timestamps, and draws documented Cytoscape.js edges.',
  },
  {
    feature: 'Contradiction & Missing-Evidence Engine',
    status: 'Implemented',
    notes: 'Deterministic cross-document checks for amount mismatches, date conflicts, duplicate UTRs, and side-by-side excerpts; gaps framed strictly as recommendations.',
  },
  {
    feature: 'Server-Side Gemini Reasoning & Fencing',
    status: 'Implemented',
    notes: 'Runs strictly in server.ts with GEMINI_API_KEY, XML <untrusted_evidence> escaping, Zod schema validation, and automatic citation stripping/downgrading.',
  },
  {
    feature: 'Demo Workspace (Local Persistence & Reset)',
    status: 'Simulated',
    notes: '4 synthetic bilingual cases stored in browser localStorage so judges can test without signing in or modifying Cloud Firestore.',
  },
  {
    feature: 'Bank / UPI Transaction-Flow Reconstruction',
    status: 'Simulated',
    notes: 'Parses uploaded synthetic CSV/text statements deterministically. No live bank, NPCI, or payment-rail connectivity.',
  },
  {
    feature: 'Officer Role Switcher (Investigator / Analyst / Reviewer)',
    status: 'Simulated',
    notes: 'Demonstrates UI workflow gating only. Firestore access control is enforced strictly by authenticated ownerId and admin identity.',
  },
  {
    feature: 'Police Systems, CDR/CAF, WHOIS & NCRP 1930',
    status: 'Simulated',
    notes: 'Never connected. Referenced only as lawful missing-evidence recommendations for synthetic training exercises.',
  },
  {
    feature: 'Template Report & Scanned-PDF Handling',
    status: 'Fallback',
    notes: 'Deterministic Template Report works offline or when Gemini times out/is unconfigured; scanned image-only PDFs return 422 asking for an OCR transcript.',
  },
];

function statusStyle(status: CapabilityRow['status']) {
  if (status === 'Implemented') return 'bg-emerald-950/60 text-emerald-300 border-emerald-500/30';
  if (status === 'Simulated') return 'bg-amber-950/60 text-amber-300 border-amber-500/30';
  return 'bg-violet-950/60 text-violet-300 border-violet-500/30';
}

export function JudgeDemoModal({
  open,
  onClose,
  isDemoMode,
  geminiConfigured,
  onJumpToShowcase,
  onResetDemo,
}: JudgeDemoModalProps) {
  const [tab, setTab] = useState<ModalTab>('script');
  const [resetBusy, setResetBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleReset = async () => {
    setResetBusy(true);
    try {
      await onResetDemo();
      onClose();
    } finally {
      setResetBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="judge-guide-title"
    >
      <div className="bg-[#0d1424] border border-[#243654] rounded-xl max-w-4xl w-full max-h-[90vh] flex flex-col overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-[#1d2b44] bg-[#0a101e]">
          <div>
            <h2 id="judge-guide-title" className="text-lg font-semibold text-white">
              Hackathon Judge Demo Guide
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Synthetic training prototype · Showcase case <span className="font-mono text-cyan-300">TN-CYB-2026-DEMO</span> · Gemini API:{' '}
              <span className={geminiConfigured ? 'text-emerald-300' : 'text-amber-300'}>
                {geminiConfigured ? 'configured server-side' : 'offline (deterministic fallback active)'}
              </span>
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close judge demo guide"
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-[#1a2740] cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Sub-navigation Tabs */}
        <div className="flex items-center justify-between gap-3 px-6 border-b border-[#1d2b44] bg-[#0b1220] flex-wrap">
          <div role="tablist" aria-label="Judge guide sections" className="flex items-center gap-1 overflow-x-auto">
            {[
              { id: 'script' as const, label: '3-Min Demo Path', icon: Clock },
              { id: 'capabilities' as const, label: 'Implemented vs Simulated', icon: ShieldCheck },
              { id: 'architecture' as const, label: 'Architecture', icon: Layers },
            ].map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  role="tab"
                  type="button"
                  aria-selected={active}
                  onClick={() => setTab(item.id)}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-3 text-xs font-medium border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
                    active
                      ? 'border-cyan-400 text-cyan-300'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                  {item.label}
                </button>
              );
            })}
          </div>

          {isDemoMode && (
            <button
              type="button"
              onClick={() => void handleReset()}
              disabled={resetBusy}
              className="inline-flex items-center gap-1.5 my-2 px-3 py-1.5 rounded-md bg-[#162238] hover:bg-[#1e2f4d] border border-[#2a3f63] text-xs text-slate-200 disabled:opacity-50 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              {resetBusy ? 'Resetting...' : 'Reset Demo Workspace'}
            </button>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {tab === 'script' && (
            <div className="space-y-4">
              <div className="text-xs text-slate-300 bg-[#090f1d] border border-[#1d2b44] rounded-lg p-3.5 leading-relaxed">
                Every step below uses <span className="font-mono text-cyan-300">TN-CYB-2026-DEMO</span> (100% synthetic records — fictional phone numbers, <span className="font-mono">.example</span> URLs, and dummy UPI handles). Outputs are reproducible and resettable at any time.
              </div>
              <ol className="space-y-3">
                {DEMO_STEPS.map((step, idx) => (
                  <li
                    key={step.time}
                    className="bg-[#0a1120] border border-[#1d2b44] rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono text-cyan-400 tabular-nums">{step.time}</span>
                        <span className="text-slate-600">·</span>
                        <span className="font-semibold text-white">
                          {idx + 1}. {step.title}
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{step.action}</p>
                      <p className="text-xs text-emerald-300/90 flex items-start gap-1.5 pt-0.5">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>{step.expected}</span>
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        onJumpToShowcase(step.tab);
                        onClose();
                      }}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {step.buttonLabel}
                      <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {tab === 'capabilities' && (
            <div className="space-y-4">
              <p className="text-xs text-slate-400 leading-relaxed">
                Exact status of each workstation capability. We label simulated subsystems and offline fallbacks explicitly so evaluators can distinguish live logic from training-sandbox stubs.
              </p>
              <div className="overflow-x-auto border border-[#1d2b44] rounded-lg">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-[#0b1220] border-b border-[#1d2b44] text-slate-400">
                      <th className="py-2.5 px-3.5 font-medium">Capability</th>
                      <th className="py-2.5 px-3.5 font-medium whitespace-nowrap">Status</th>
                      <th className="py-2.5 px-3.5 font-medium">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#172236]">
                    {CAPABILITY_ROWS.map((row) => (
                      <tr key={row.feature} className="align-top hover:bg-[#10192b]">
                        <td className="py-3 px-3.5 font-medium text-slate-100 whitespace-nowrap">
                          {row.feature}
                        </td>
                        <td className="py-3 px-3.5 whitespace-nowrap">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[11px] font-medium ${statusStyle(row.status)}`}
                          >
                            {row.status}
                          </span>
                        </td>
                        <td className="py-3 px-3.5 text-slate-300 leading-relaxed">{row.notes}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === 'architecture' && (
            <div className="space-y-4">
              <p className="text-xs text-slate-400 leading-relaxed">
                End-to-end trust boundary diagram: deterministic forensic logic executes locally with reproducible outputs, API secrets never leave Express, and Cloud Firestore enforces least-privilege ownership rules.
              </p>
              <div className="bg-[#070b14] border border-[#1d2b44] rounded-xl p-4 overflow-x-auto">
                <svg
                  viewBox="0 0 820 330"
                  role="img"
                  aria-label="CYBERTRACE AI Architecture Diagram showing React Client, Deterministic Forensics Engine, Express Server API, Gemini API with Prompt-Injection Fencing, and Firebase Auth/Firestore"
                  className="w-full min-w-[680px] h-auto"
                >
                  <defs>
                    <marker id="arrowCyan" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                      <path d="M0,0 L8,4 L0,8 z" fill="#22d3ee" />
                    </marker>
                    <marker id="arrowViolet" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                      <path d="M0,0 L8,4 L0,8 z" fill="#a78bfa" />
                    </marker>
                    <marker id="arrowAmber" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                      <path d="M0,0 L8,4 L0,8 z" fill="#f59e0b" />
                    </marker>
                  </defs>

                  {/* Zone backgrounds */}
                  <rect x="12" y="16" width="248" height="296" rx="10" fill="#0b1220" stroke="#1e2f4d" />
                  <text x="26" y="38" fill="#94a3b8" fontSize="11" fontWeight="600">BROWSER CLIENT (React + TS)</text>

                  <rect x="288" y="16" width="256" height="296" rx="10" fill="#0b1220" stroke="#1e2f4d" />
                  <text x="302" y="38" fill="#94a3b8" fontSize="11" fontWeight="600">EXPRESS SERVER (Node.js :3000)</text>

                  <rect x="572" y="16" width="236" height="296" rx="10" fill="#0b1220" stroke="#1e2f4d" />
                  <text x="586" y="38" fill="#94a3b8" fontSize="11" fontWeight="600">PERSISTENCE &amp; AI SERVICES</text>

                  {/* Client boxes */}
                  <rect x="28" y="58" width="216" height="62" rx="8" fill="#0f1a2e" stroke="#22d3ee" strokeOpacity="0.6" />
                  <text x="42" y="82" fill="#f8fafc" fontSize="12" fontWeight="600">Workstation UI</text>
                  <text x="42" y="100" fill="#94a3b8" fontSize="10">Dashboard · Vault · Timeline</text>
                  <text x="42" y="112" fill="#94a3b8" fontSize="10">Cytoscape Graph · Recharts · Export</text>

                  <rect x="28" y="138" width="216" height="74" rx="8" fill="#0f1a2e" stroke="#22d3ee" strokeOpacity="0.6" />
                  <text x="42" y="162" fill="#f8fafc" fontSize="12" fontWeight="600">Deterministic Engine</text>
                  <text x="42" y="178" fill="#67e8f9" fontSize="10">src/shared/forensics.ts</text>
                  <text x="42" y="192" fill="#94a3b8" fontSize="10">SHA-256 · Normalization · Flows</text>
                  <text x="42" y="204" fill="#94a3b8" fontSize="10">Contradictions · Report Citation Audit</text>

                  <rect x="28" y="230" width="216" height="62" rx="8" fill="#0f1a2e" stroke="#f59e0b" strokeOpacity="0.6" />
                  <text x="42" y="254" fill="#f8fafc" fontSize="12" fontWeight="600">Demo Mode Sandbox</text>
                  <text x="42" y="270" fill="#fcd34d" fontSize="10">localStorage (Resettable)</text>
                  <text x="42" y="282" fill="#94a3b8" fontSize="10">4 synthetic cases · 0 live PII</text>

                  {/* Server boxes */}
                  <rect x="304" y="58" width="224" height="62" rx="8" fill="#0f1a2e" stroke="#22d3ee" strokeOpacity="0.6" />
                  <text x="318" y="82" fill="#f8fafc" fontSize="12" fontWeight="600">Safe Upload &amp; Hashing API</text>
                  <text x="318" y="98" fill="#67e8f9" fontSize="10">POST /api/evidence/parse</text>
                  <text x="318" y="112" fill="#94a3b8" fontSize="10">multer (10MB) · .txt/.csv/.pdf · unpdf</text>

                  <rect x="304" y="138" width="224" height="86" rx="8" fill="#0f1a2e" stroke="#a78bfa" strokeOpacity="0.7" />
                  <text x="318" y="162" fill="#f8fafc" fontSize="12" fontWeight="600">AI Proxy &amp; Safety Gate</text>
                  <text x="318" y="178" fill="#c4b5fd" fontSize="10">POST /api/ai/analyze</text>
                  <text x="318" y="192" fill="#94a3b8" fontSize="10">XML &lt;untrusted_evidence&gt; escaping</text>
                  <text x="318" y="204" fill="#94a3b8" fontSize="10">Zod validation · citation grounding</text>
                  <text x="318" y="216" fill="#94a3b8" fontSize="10">Downgrades uncited claims</text>

                  <rect x="304" y="242" width="224" height="50" rx="8" fill="#0f1a2e" stroke="#334155" />
                  <text x="318" y="264" fill="#f8fafc" fontSize="12" fontWeight="600">Health &amp; Hash Verify</text>
                  <text x="318" y="280" fill="#94a3b8" fontSize="10">/api/health · /api/evidence/verify-hash</text>

                  {/* External boxes */}
                  <rect x="588" y="68" width="204" height="78" rx="8" fill="#0f1a2e" stroke="#22d3ee" strokeOpacity="0.6" />
                  <text x="602" y="92" fill="#f8fafc" fontSize="12" fontWeight="600">Firebase Auth &amp; Firestore</text>
                  <text x="602" y="108" fill="#67e8f9" fontSize="10">Google Sign-In · Email Verified</text>
                  <text x="602" y="122" fill="#94a3b8" fontSize="10">ownerId rules · SHA-256 regex</text>
                  <text x="602" y="136" fill="#94a3b8" fontSize="10">Immutable auditEvents log</text>

                  <rect x="588" y="176" width="204" height="78" rx="8" fill="#0f1a2e" stroke="#a78bfa" strokeOpacity="0.7" />
                  <text x="602" y="200" fill="#f8fafc" fontSize="12" fontWeight="600">Gemini Interactions API</text>
                  <text x="602" y="216" fill="#c4b5fd" fontSize="10">Model: gemini-helium</text>
                  <text x="602" y="230" fill="#94a3b8" fontSize="10">Server-only GEMINI_API_KEY</text>
                  <text x="602" y="244" fill="#94a3b8" fontSize="10">Strict JSON schema output</text>

                  <text x="588" y="286" fill="#64748b" fontSize="10">Keys never exposed to browser</text>

                  {/* Arrows */}
                  <line x1="136" y1="120" x2="136" y2="136" stroke="#22d3ee" strokeWidth="1.5" markerEnd="url(#arrowCyan)" />
                  <line x1="244" y1="89" x2="302" y2="89" stroke="#22d3ee" strokeWidth="1.5" markerEnd="url(#arrowCyan)" />
                  <line x1="244" y1="175" x2="302" y2="175" stroke="#a78bfa" strokeWidth="1.5" markerEnd="url(#arrowViolet)" />
                  <line x1="528" y1="186" x2="586" y2="210" stroke="#a78bfa" strokeWidth="1.5" markerEnd="url(#arrowViolet)" />
                  <path d="M 244 74 C 380 28, 520 28, 586 92" fill="none" stroke="#22d3ee" strokeWidth="1.5" strokeDasharray="4 3" markerEnd="url(#arrowCyan)" />
                  <line x1="136" y1="212" x2="136" y2="228" stroke="#f59e0b" strokeWidth="1.5" markerEnd="url(#arrowAmber)" />
                </svg>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div className="bg-[#0a1120] border border-[#1d2b44] rounded-lg p-3 space-y-1">
                  <div className="flex items-center gap-1.5 text-cyan-300 font-medium">
                    <Cpu className="w-3.5 h-3.5" aria-hidden="true" /> Deterministic Core
                  </div>
                  <p className="text-slate-400">Same input yields identical hashes, entity spans, timelines, graphs, and reports.</p>
                </div>
                <div className="bg-[#0a1120] border border-[#1d2b44] rounded-lg p-3 space-y-1">
                  <div className="flex items-center gap-1.5 text-violet-300 font-medium">
                    <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" /> AI Trust Fence
                  </div>
                  <p className="text-slate-400">Uploads are XML-escaped inside &lt;untrusted_evidence&gt; tags; uncited AI facts are downgraded.</p>
                </div>
                <div className="bg-[#0a1120] border border-[#1d2b44] rounded-lg p-3 space-y-1">
                  <div className="flex items-center gap-1.5 text-emerald-300 font-medium">
                    <Database className="w-3.5 h-3.5" aria-hidden="true" /> Protected Data
                  </div>
                  <p className="text-slate-400">Unauthenticated Cloud Firestore reads/writes are denied; demo changes stay local.</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
