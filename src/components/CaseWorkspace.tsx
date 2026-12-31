import React, { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  FileText,
  GitBranch,
  History,
  ListChecks,
  MessageSquare,
  Play,
  Plus,
  Printer,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  auditReportClaimCitations,
  buildContradictionComparisons,
  reconstructTransactionFlows,
} from '../shared/forensics';
import type { CopilotLanguagePreference } from '../shared/copilot';
import {
  CaseReport,
  CopilotMessage,
  EvidenceItem,
  FullCaseBundle,
  OfficerRole,
  PipelineStage,
} from '../shared/types';
import { addEvidenceInputSchema } from '../shared/validation';
import { exportCaseCsv, exportCaseJson, exportCasePrintableHtml } from '../lib/exportUtils';
import { ChronologicalTimeline } from './ChronologicalTimeline';
import { GraphPanel } from './GraphPanel';
import { InvestigationCopilot } from './InvestigationCopilot';
import { PrintReportPreviewModal } from './PrintReportPreviewModal';

interface CaseWorkspaceProps {
  bundle: FullCaseBundle;
  role: OfficerRole;
  isDemoMode: boolean;
  geminiConfigured: boolean;
  onBack: () => void;
  onAddEvidence: (payload: {
    label: string;
    fileName: string;
    sourceType: EvidenceItem['sourceType'];
    contentText: string;
    eventDate: string;
    rawFileSha256?: string;
    sizeBytes?: number;
  }) => Promise<void>;
  onVerifyEvidenceHash: (ev: EvidenceItem) => Promise<{ matches: boolean; computedHash: string }>;
  onToggleFinding: (findingId: string, resolved: boolean) => Promise<void>;
  onRunPipelineStage: (stage: PipelineStage) => Promise<void>;
  onGenerateReport: (mode: 'gemini' | 'deterministic') => Promise<{ error?: string; report?: CaseReport }>;
  onAskCopilot: (
    question: string,
    mode: 'gemini' | 'deterministic',
    preferredLanguage: CopilotLanguagePreference
  ) => Promise<{ error?: string; code?: string }>;
  onSaveCopilotReport: (
    question: string,
    message: CopilotMessage
  ) => Promise<{ error?: string; report?: CaseReport }>;
  onClearCopilotHistory: () => Promise<void>;
  onUpdateStatus: (status: FullCaseBundle['caseRecord']['status']) => Promise<void>;
  initialTab?: WorkspaceTab;
}

export type WorkspaceTab = 'overview' | 'vault' | 'timeline' | 'graph' | 'transactions' | 'checks' | 'reports' | 'copilot';

const PIPELINE_STEPS: Array<{ id: PipelineStage; label: string; desc: string }> = [
  { id: 'extract', label: '1. Extract', desc: 'Parse text & extract raw indicators' },
  { id: 'normalize', label: '2. Normalize', desc: 'Canonical phones, dates, INR & URLs' },
  { id: 'correlate', label: '3. Correlate', desc: 'Link shared IDs into timeline & graph' },
  { id: 'verify', label: '4. Verify', desc: 'SHA-256, missing items & contradictions' },
  { id: 'report', label: '5. Report', desc: 'Facts, hypotheses & citations' },
];

export function CaseWorkspace({
  bundle,
  role,
  isDemoMode,
  geminiConfigured,
  onBack,
  onAddEvidence,
  onVerifyEvidenceHash,
  onToggleFinding,
  onRunPipelineStage,
  onGenerateReport,
  onAskCopilot,
  onSaveCopilotReport,
  onClearCopilotHistory,
  onUpdateStatus,
  initialTab = 'overview',
}: CaseWorkspaceProps) {
  const { caseRecord, evidence, entities, findings, reports, auditEvents, copilotMessages = [] } = bundle;
  const [activeTab, setActiveTab] = useState<WorkspaceTab>(initialTab);
  const [entityTypeFilter, setEntityTypeFilter] = useState<string>('all');
  const [showAddEvidence, setShowAddEvidence] = useState(false);

  // Add-evidence form state
  const [evLabel, setEvLabel] = useState('');
  const [evFileName, setEvFileName] = useState('evidence_note.txt');
  const [evSourceType, setEvSourceType] = useState<EvidenceItem['sourceType']>('pasted_text');
  const [evEventDate, setEvEventDate] = useState(new Date().toISOString().slice(0, 10));
  const [evText, setEvText] = useState('');
  const [evRawFileSha256, setEvRawFileSha256] = useState<string | undefined>(undefined);
  const [evSize, setEvSize] = useState<number | undefined>(undefined);
  const [evUploading, setEvUploading] = useState(false);
  const [evError, setEvError] = useState<string | null>(null);
  const [evSaving, setEvSaving] = useState(false);

  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [hashFeedback, setHashFeedback] = useState<Record<string, { matches: boolean; hash: string }>>({});
  const [pipelineBusy, setPipelineBusy] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiMessage, setAiMessage] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string>(evidence[0]?.evidenceId ?? '');
  const [selectedReportId, setSelectedReportId] = useState<string>(reports[0]?.reportId ?? '');
  const [timelineViewMode, setTimelineViewMode] = useState<'chronology' | 'entities'>('chronology');
  const [showPrintPreview, setShowPrintPreview] = useState(false);

  const isClosed = caseRecord.status === 'closed';
  const canEdit = role !== 'reviewer' && !isClosed;

  const txSummary = useMemo(
    () => reconstructTransactionFlows(entities, findings),
    [entities, findings]
  );

  const missingFindings = useMemo(
    () => findings.filter((f) => f.kind === 'missing_evidence'),
    [findings]
  );

  const contradictionFindings = useMemo(
    () => findings.filter((f) => f.kind === 'contradiction'),
    [findings]
  );

  const filteredEntities = useMemo(() => {
    if (entityTypeFilter === 'all') return entities;
    return entities.filter((e) => e.type === entityTypeFilter);
  }, [entities, entityTypeFilter]);

  const txChartData = useMemo(
    () =>
      txSummary.hops.map((h, i) => ({
        hop: `#${i + 1} ${h.referenceId.slice(-4)}`,
        amount: h.amountInr,
        route: `${h.fromAccount} -> ${h.toAccount}`,
      })),
    [txSummary.hops]
  );

  const contradictionComparisons = useMemo(
    () => buildContradictionComparisons(findings, evidence, entities),
    [findings, evidence, entities]
  );

  const activeEvidence = evidence.find((e) => e.evidenceId === selectedEvidenceId) ?? evidence[0];
  const latestReport = reports.find((r) => r.reportId === selectedReportId) ?? reports[0];

  const reportCitationAudit = useMemo(
    () => (latestReport ? auditReportClaimCitations(latestReport, evidence) : null),
    [latestReport, evidence]
  );

  const handleEvidenceFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setEvError(null);
    setEvUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const resp = await fetch('/api/evidence/parse', { method: 'POST', body: formData });
      const data = await resp.json();
      if (!resp.ok) {
        setEvError(data?.error || 'Could not parse uploaded file.');
        return;
      }
      setEvFileName(data.fileName);
      setEvSourceType(data.sourceType);
      setEvText(data.extractedText);
      setEvRawFileSha256(data.rawFileSha256 || data.sha256Hash);
      setEvSize(data.sizeBytes);
      if (!evLabel.trim()) {
        setEvLabel(data.fileName.replace(/\.[^.]+$/, ''));
      }
    } catch {
      setEvError('Unable to reach file parsing API.');
    } finally {
      setEvUploading(false);
    }
  };

  const handleAddEvidenceSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setEvError(null);
    const parsed = addEvidenceInputSchema.safeParse({
      label: evLabel,
      fileName: evFileName,
      sourceType: evSourceType,
      contentText: evText,
      eventDate: evEventDate,
    });
    if (!parsed.success) {
      setEvError(parsed.error.issues[0]?.message || 'Check evidence form inputs.');
      return;
    }
    setEvSaving(true);
    try {
      await onAddEvidence({
        ...parsed.data,
        eventDate: parsed.data.eventDate || '',
        rawFileSha256: evRawFileSha256,
        sizeBytes: evSize,
      });
      setEvLabel('');
      setEvFileName('evidence_note.txt');
      setEvSourceType('pasted_text');
      setEvText('');
      setEvRawFileSha256(undefined);
      setEvSize(undefined);
      setShowAddEvidence(false);
    } catch (err) {
      setEvError(err instanceof Error ? err.message : 'Failed to save evidence item.');
    } finally {
      setEvSaving(false);
    }
  };

  const handleVerifyHash = async (ev: EvidenceItem) => {
    setVerifyingId(ev.evidenceId);
    try {
      const result = await onVerifyEvidenceHash(ev);
      setHashFeedback((prev) => ({
        ...prev,
        [ev.evidenceId]: { matches: result.matches, hash: result.computedHash },
      }));
    } finally {
      setVerifyingId(null);
    }
  };

  const handlePipelineRun = async (stage: PipelineStage) => {
    setPipelineBusy(true);
    setAiMessage(null);
    try {
      await onRunPipelineStage(stage);
      setAiMessage({ kind: 'ok', text: `Pipeline stage "${stage}" completed and records updated.` });
    } catch (err) {
      setAiMessage({ kind: 'error', text: err instanceof Error ? err.message : 'Pipeline stage failed.' });
    } finally {
      setPipelineBusy(false);
    }
  };

  const handleReportGen = async (mode: 'gemini' | 'deterministic') => {
    setAiBusy(true);
    setAiMessage(null);
    try {
      const res = await onGenerateReport(mode);
      if (res.error) {
        setAiMessage({ kind: 'error', text: res.error });
      } else {
        setAiMessage({
          kind: 'ok',
          text:
            mode === 'gemini'
              ? 'Server-side Gemini generated a schema-validated bilingual report with evidence citations.'
              : 'Deterministic citation-grounded template report generated.',
        });
        if (res.report) setSelectedReportId(res.report.reportId);
        setActiveTab('reports');
      }
    } catch (err) {
      setAiMessage({ kind: 'error', text: err instanceof Error ? err.message : 'Report generation failed.' });
    } finally {
      setAiBusy(false);
    }
  };

  const stageOrder = ['none', 'extract', 'normalize', 'correlate', 'verify', 'report'];
  const currentStageIdx = stageOrder.indexOf(caseRecord.lastPipelineStage);

  const tabs: Array<{ id: WorkspaceTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'overview', label: 'Overview', icon: Play },
    { id: 'vault', label: `Evidence Vault (${evidence.length})`, icon: ShieldCheck },
    { id: 'timeline', label: `Timeline (${evidence.length + txSummary.hops.length})`, icon: History },
    { id: 'graph', label: 'Graph', icon: GitBranch },
    { id: 'transactions', label: `Transactions (${txSummary.hops.length})`, icon: FileText },
    { id: 'checks', label: `Checks (${missingFindings.length + contradictionFindings.length})`, icon: ListChecks },
    { id: 'reports', label: `Reports (${reports.length})`, icon: Sparkles },
    { id: 'copilot', label: copilotMessages.length > 0 ? `Copilot (${copilotMessages.length})` : 'Copilot', icon: MessageSquare },
  ];

  return (
    <div className="space-y-6">
      {/* Case Header */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 border-b border-[#1d2b44] pb-5">
        <div className="space-y-1.5 min-w-0">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-300 transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Back to Dashboard
          </button>
          <div className="flex items-center gap-2 text-xs text-slate-400 flex-wrap font-mono">
            <span className="text-cyan-400">{caseRecord.caseNumber}</span>
            <span aria-hidden="true">·</span>
            <span>
              {{
                upi_phishing: 'UPI Phishing',
                job_scam: 'Job Scam',
                account_takeover: 'Account Takeover',
                investment_fraud: 'Investment Fraud',
                sim_swap: 'SIM Swap',
                other: 'Other',
              }[caseRecord.category]}
            </span>
            <span aria-hidden="true">·</span>
            <span className="capitalize">{caseRecord.complaintLanguage} complaint</span>
            {caseRecord.isDemo && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-violet-300">Synthetic Demo</span>
              </>
            )}
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">{caseRecord.title}</h1>
        </div>

        <div className="flex items-center gap-2 flex-wrap shrink-0">
          <select
            value={caseRecord.status}
            onChange={(e) => onUpdateStatus(e.target.value as FullCaseBundle['caseRecord']['status'])}
            disabled={role === 'analyst' || isClosed}
            aria-label="Case workflow status"
            className="px-3 py-2 bg-[#0d1424] border border-[#243654] rounded-lg text-xs text-slate-100 outline-none focus:border-cyan-400 disabled:opacity-60"
          >
            <option value="intake">Status: Intake</option>
            <option value="analyzing">Status: Analyzing</option>
            <option value="review">Status: Under Review</option>
            <option value="closed">Status: Closed (Locked)</option>
          </select>

          <button
            type="button"
            onClick={() => exportCaseJson(bundle)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#111b2f] hover:bg-[#1a2945] border border-[#223352] text-xs text-slate-200 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            JSON
          </button>
          <button
            type="button"
            onClick={() => exportCaseCsv(bundle)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#111b2f] hover:bg-[#1a2945] border border-[#223352] text-xs text-slate-200 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            CSV
          </button>
          <button
            type="button"
            onClick={() => setShowPrintPreview(true)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#111b2f] hover:bg-[#1a2945] border border-cyan-500/35 text-xs text-cyan-300 font-medium whitespace-nowrap cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" aria-hidden="true" />
            Print / PDF
          </button>
        </div>
      </div>

      {/* Tab Bar */}
      <nav aria-label="Case workspace sections" className="flex items-center gap-1 overflow-x-auto pb-1 border-b border-[#1d2b44]">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-t-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                active
                  ? 'bg-[#121c30] text-cyan-300 border-b-2 border-cyan-400'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-[#0d1424]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              {tab.label}
            </button>
          );
        })}
      </nav>

      {aiMessage && (
        <div
          role={aiMessage.kind === 'error' ? 'alert' : 'status'}
          className={`text-xs rounded-lg p-3 border ${
            aiMessage.kind === 'error'
              ? 'bg-rose-950/50 border-rose-500/30 text-rose-200'
              : 'bg-cyan-950/40 border-cyan-500/30 text-cyan-200'
          }`}
        >
          {aiMessage.text}
        </div>
      )}

      {/* TAB 1: Overview & Pipeline */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <section className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Multi-Stage Investigation Pipeline</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Deterministic stages run locally; Gemini reasoning executes server-side with schema validation.
                </p>
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  disabled={aiBusy || !canEdit || evidence.length === 0}
                  onClick={() => handleReportGen('gemini')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold cursor-pointer whitespace-nowrap"
                >
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                  {aiBusy ? 'Analyzing...' : 'Run Gemini Analysis'}
                </button>
                <button
                  type="button"
                  disabled={aiBusy || !canEdit || evidence.length === 0}
                  onClick={() => handleReportGen('deterministic')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#142038] hover:bg-[#1e2f4f] disabled:opacity-50 border border-[#283b5c] text-slate-200 text-xs font-medium cursor-pointer whitespace-nowrap"
                >
                  Template Report
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
              {PIPELINE_STEPS.map((step, idx) => {
                const done = currentStageIdx >= idx + 1;
                return (
                  <button
                    key={step.id}
                    type="button"
                    disabled={pipelineBusy || !canEdit}
                    onClick={() => handlePipelineRun(step.id)}
                    className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer disabled:opacity-60 ${
                      done
                        ? 'bg-[#111e33] border-cyan-500/40 text-white'
                        : 'bg-[#070b14] border-[#1d2b44] hover:border-[#324a73] text-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold">{step.label}</span>
                      {done && <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" aria-hidden="true" />}
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 leading-snug">{step.desc}</p>
                  </button>
                );
              })}
            </div>

            {!geminiConfigured && (
              <p className="text-[11px] text-amber-300/90">
                Server Gemini API key is not detected yet. Deterministic extraction, hashing, graph,
                contradictions, and template reports work immediately; Gemini analysis will report a clear
                configuration message until the secret is available on the server.
              </p>
            )}
          </section>

          {/* Bilingual Summaries */}
          <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-2">
              <h2 className="text-sm font-semibold text-white">English Summary</h2>
              <p className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap">
                {caseRecord.summaryEn || 'Not available — run the investigation pipeline or Gemini analysis.'}
              </p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-2">
              <h2 className="text-sm font-semibold text-white">Tamil Summary (தமிழ் சுருக்கம்)</h2>
              <p className="text-sm text-slate-200 font-tamil whitespace-pre-wrap">
                {caseRecord.summaryTa || 'தற்போது கிடைக்கவில்லை — பகுப்பாய்வை இயக்கவும்.'}
              </p>
            </div>
          </section>

          <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Normalized Entities</p>
              <p className="text-xl font-bold font-mono text-white tabular-nums mt-1">{entities.length}</p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Reconstructed Hops</p>
              <p className="text-xl font-bold font-mono text-cyan-300 tabular-nums mt-1">{txSummary.hops.length}</p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Missing Evidence</p>
              <p className="text-xl font-bold font-mono text-amber-300 tabular-nums mt-1">
                {missingFindings.filter((m) => !m.resolved).length}
              </p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Contradictions</p>
              <p className="text-xl font-bold font-mono text-violet-300 tabular-nums mt-1">
                {contradictionFindings.length}
              </p>
            </div>
          </section>

          {isClosed && (
            <p className="text-xs text-amber-300 bg-amber-950/30 border border-amber-500/30 rounded-lg p-3">
              This case is marked Closed and locked against non-admin mutations by Firestore security rules.
            </p>
          )}
          {role === 'reviewer' && !isClosed && (
            <p className="text-xs text-slate-300 bg-[#0d1424] border border-[#1d2b44] rounded-lg p-3">
              Active persona: Reviewer (read-only evidence inspection and status sign-off). Switch persona in the top bar to Investigator or Analyst to add evidence.
            </p>
          )}
        </div>
      )}

      {/* TAB 2: Evidence Vault & Audit Trail */}
      {activeTab === 'vault' && (
        <div className="space-y-6">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div>
              <h2 className="text-base font-semibold text-white">SHA-256 Evidence Vault</h2>
              <p className="text-xs text-slate-400">
                Every uploaded file or statement is hashed deterministically. Content is treated as untrusted data.
              </p>
            </div>
            {canEdit && (
              <button
                type="button"
                onClick={() => setShowAddEvidence((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                {showAddEvidence ? 'Close Form' : 'Add Evidence'}
              </button>
            )}
          </div>

          {showAddEvidence && (
            <form onSubmit={handleAddEvidenceSubmit} className="bg-[#0d1424] border border-cyan-500/30 rounded-xl p-5 space-y-4">
              {evError && (
                <div role="alert" className="text-xs text-rose-300 bg-rose-950/50 border border-rose-500/30 rounded-lg p-3">
                  {evError}
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <label className="block space-y-1">
                  <span className="text-xs text-slate-300">Evidence Label</span>
                  <input
                    type="text"
                    value={evLabel}
                    onChange={(e) => setEvLabel(e.target.value)}
                    required
                    placeholder="e.g., Bank Statement CSV"
                    className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm text-white outline-none focus:border-cyan-400"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-xs text-slate-300">Source Type</span>
                  <select
                    value={evSourceType}
                    onChange={(e) => setEvSourceType(e.target.value as EvidenceItem['sourceType'])}
                    className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm text-white outline-none focus:border-cyan-400"
                  >
                    <option value="pasted_text">Pasted Text</option>
                    <option value="csv_upload">CSV Statement</option>
                    <option value="bank_statement">Bank Ledger</option>
                    <option value="chat_log">Chat / SMS Log</option>
                    <option value="txt_upload">TXT File</option>
                    <option value="pdf_upload">PDF Extract</option>
                  </select>
                </label>
                <label className="block space-y-1">
                  <span className="text-xs text-slate-300">Event Date</span>
                  <input
                    type="date"
                    value={evEventDate}
                    onChange={(e) => setEvEventDate(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm font-mono text-white outline-none focus:border-cyan-400"
                  />
                </label>
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-xs text-slate-300">Evidence Text or CSV Rows</span>
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-200 bg-[#142038] hover:bg-[#1c2c4a] border border-[#283b5c] px-2.5 py-1 rounded-md cursor-pointer">
                    <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{evUploading ? 'Parsing...' : 'Upload TXT / CSV / PDF'}</span>
                    <input type="file" accept=".txt,.csv,.pdf" onChange={handleEvidenceFile} className="sr-only" />
                  </label>
                </div>
                <textarea
                  value={evText}
                  onChange={(e) => {
                    setEvText(e.target.value);
                    if (evRawFileSha256 || evSize !== undefined) {
                      setEvRawFileSha256(undefined);
                      setEvSize(undefined);
                      setEvFileName('evidence_note.txt');
                      setEvSourceType('pasted_text');
                    }
                  }}
                  rows={5}
                  required
                  placeholder="Paste SMS excerpt, Tamil/English note, or CSV ledger (date,from,to,amount,reference)..."
                  className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm font-mono text-slate-100 outline-none focus:border-cyan-400"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowAddEvidence(false)}
                  className="px-3.5 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={evSaving || evUploading}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 text-xs font-semibold cursor-pointer"
                >
                  {evSaving ? 'Vaulting...' : 'Vault & Hash Evidence'}
                </button>
              </div>
            </form>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 space-y-3">
              {evidence.map((ev) => {
                const check = hashFeedback[ev.evidenceId];
                const isSelected = activeEvidence?.evidenceId === ev.evidenceId;
                return (
                  <div
                    key={ev.evidenceId}
                    className={`bg-[#0d1424] border rounded-xl p-4 space-y-2.5 ${
                      isSelected ? 'border-cyan-500/50' : 'border-[#1d2b44]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <button
                        type="button"
                        onClick={() => setSelectedEvidenceId(ev.evidenceId)}
                        className="text-left cursor-pointer min-w-0"
                      >
                        <div className="font-mono text-xs text-cyan-400">{ev.evidenceId}</div>
                        <div className="text-sm font-semibold text-white">{ev.label}</div>
                        <div className="text-xs text-slate-400 mt-0.5">
                          {ev.fileName} · {ev.sizeBytes} bytes · {ev.eventDate || 'Date not available'} ·{' '}
                          <span
                            className={
                              ev.integrityStatus === 'verified'
                                ? 'text-emerald-400'
                                : ev.integrityStatus === 'mismatch'
                                  ? 'text-rose-400'
                                  : 'text-amber-300'
                            }
                          >
                            {ev.integrityStatus}
                          </span>
                        </div>
                      </button>
                      <button
                        type="button"
                        disabled={verifyingId === ev.evidenceId}
                        onClick={() => handleVerifyHash(ev)}
                        className="px-3 py-1.5 rounded-md bg-[#142038] hover:bg-[#1e2f4f] border border-[#283b5c] text-xs text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        {verifyingId === ev.evidenceId ? 'Verifying...' : 'Verify SHA-256'}
                      </button>
                    </div>

                    <div className="bg-[#070b14] rounded-md px-3 py-2 font-mono text-[11px] text-slate-300 break-all">
                      {ev.sha256Hash}
                    </div>

                    {check && (
                      <p
                        className={`text-xs font-medium ${
                          check.matches ? 'text-emerald-300' : 'text-rose-300'
                        }`}
                      >
                        {check.matches
                          ? 'Integrity verified: recomputed SHA-256 matches vaulted digest.'
                          : 'Integrity mismatch detected: recomputed digest differs from vaulted hash.'}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="lg:col-span-5 space-y-5">
              {activeEvidence && (
                <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-white">
                    Untrusted Content Preview — {activeEvidence.evidenceId}
                  </h3>
                  <pre className="text-xs text-slate-300 bg-[#070b14] border border-[#1a263b] rounded-lg p-3 whitespace-pre-wrap break-words max-h-60 overflow-y-auto font-tamil leading-relaxed">
                    {activeEvidence.extractedText}
                  </pre>
                </div>
              )}

              <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4 space-y-3">
                <h3 className="text-xs font-semibold text-white">Chain-of-Custody Audit Trail</h3>
                <ul className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                  {auditEvents.map((evt) => (
                    <li key={evt.eventId} className="text-xs border-b border-[#182438] pb-2 last:border-0">
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                        <span className="text-violet-300">{evt.action}</span>
                        <span className="text-slate-500">{evt.createdAt.slice(0, 10)}</span>
                      </div>
                      <p className="text-slate-300 mt-0.5 leading-snug">{evt.details}</p>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Interactive Chronological Timeline & Toggleable Entities Table */}
      {activeTab === 'timeline' && (
        <div className="space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">
                {timelineViewMode === 'chronology' ? 'Chronological Timeline' : 'Normalized Entities'}
              </h2>
              <p className="text-xs text-slate-400">
                {timelineViewMode === 'chronology'
                  ? 'Evidence items and reconstructed synthetic transaction hops grouped chronologically by event date.'
                  : 'All normalized indicators extracted from vaulted evidence records.'}
              </p>
            </div>

            <div
              role="group"
              aria-label="Timeline view mode"
              className="inline-flex items-center gap-1 p-1 bg-[#0d1424] border border-[#1d2b44] rounded-lg self-start"
            >
              <button
                type="button"
                onClick={() => setTimelineViewMode('chronology')}
                aria-pressed={timelineViewMode === 'chronology'}
                className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  timelineViewMode === 'chronology'
                    ? 'bg-[#16233b] text-cyan-300'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                Chronology ({evidence.length + txSummary.hops.length})
              </button>
              <button
                type="button"
                onClick={() => setTimelineViewMode('entities')}
                aria-pressed={timelineViewMode === 'entities'}
                className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  timelineViewMode === 'entities'
                    ? 'bg-[#16233b] text-cyan-300'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                Entities Table ({entities.length})
              </button>
            </div>
          </div>

          {timelineViewMode === 'chronology' ? (
            <ChronologicalTimeline
              evidence={evidence}
              findings={findings}
              onOpenEvidence={(evId) => {
                setSelectedEvidenceId(evId);
                setActiveTab('vault');
              }}
              onOpenTransactions={() => setActiveTab('transactions')}
              onOpenGraph={() => setActiveTab('graph')}
              onGoToVault={() => setActiveTab('vault')}
            />
          ) : (
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl overflow-hidden">
              <div className="p-4 border-b border-[#1d2b44] flex items-center justify-between gap-3 flex-wrap">
                <h3 className="text-sm font-semibold text-white">Normalized Entities</h3>
                <select
                  value={entityTypeFilter}
                  onChange={(e) => setEntityTypeFilter(e.target.value)}
                  aria-label="Filter entities by type"
                  className="px-3 py-1.5 bg-[#070b14] border border-[#243654] rounded-lg text-xs text-slate-200 outline-none focus:border-cyan-400"
                >
                  <option value="all">All ({entities.length})</option>
                  <option value="phone">Phone</option>
                  <option value="email">Email</option>
                  <option value="url">URL (Defanged)</option>
                  <option value="transaction">Transaction Ref</option>
                  <option value="account">Account / UPI</option>
                  <option value="date">Date</option>
                  <option value="amount">Amount (INR)</option>
                  <option value="person_alias">Alias / Handle</option>
                </select>
              </div>
              {filteredEntities.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  No entities match the selected indicator type.
                </div>
              ) : (
                <div className="overflow-x-auto max-h-[560px] overflow-y-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead className="sticky top-0 bg-[#0b1220] text-slate-400 border-b border-[#1d2b44]">
                      <tr>
                        <th className="py-2.5 px-3">Type</th>
                        <th className="py-2.5 px-3">Normalized Value</th>
                        <th className="py-2.5 px-3">Original Span</th>
                        <th className="py-2.5 px-3">Status</th>
                        <th className="py-2.5 px-3">Source EV</th>
                        <th className="py-2.5 px-3">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#172236]">
                      {filteredEntities.map((ent) => (
                        <tr key={ent.entityId} className="hover:bg-[#111b2e] align-top">
                          <td className="py-2.5 px-3 font-mono text-violet-300 whitespace-nowrap">{ent.type}</td>
                          <td className="py-2.5 px-3 font-mono text-slate-100 break-all">{ent.normalizedValue}</td>
                          <td className="py-2.5 px-3 font-mono text-slate-400 break-all">
                            <div>{ent.rawValue}</div>
                            {ent.status === 'flagged' && ent.contextSnippet.includes('[') && (
                              <div className="text-[11px] font-sans text-amber-300 mt-0.5">
                                {ent.contextSnippet.slice(ent.contextSnippet.lastIndexOf('['))}
                              </div>
                            )}
                          </td>
                          <td
                            className={`py-2.5 px-3 font-mono whitespace-nowrap ${
                              ent.status === 'flagged'
                                ? 'text-amber-300'
                                : ent.status === 'verified'
                                  ? 'text-emerald-400'
                                  : 'text-slate-400'
                            }`}
                          >
                            {ent.status}
                          </td>
                          <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedEvidenceId(ent.sourceEvidenceId);
                                setActiveTab('vault');
                              }}
                              className="text-cyan-400 hover:text-cyan-300 underline decoration-cyan-500/40 cursor-pointer"
                            >
                              {ent.sourceEvidenceId}
                            </button>
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                            {ent.eventTimestamp || 'Not available'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 4: Interactive Cytoscape.js Graph */}
      {activeTab === 'graph' && (
        <section className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-3">
          <div>
            <h2 className="text-base font-semibold text-white">Evidence Relationship Graph (Cytoscape.js)</h2>
            <p className="text-xs text-slate-400">
              Links the case, vaulted evidence items, normalized indicators, and synthetic transaction accounts.
            </p>
          </div>
          <GraphPanel caseRecord={caseRecord} evidence={evidence} entities={entities} findings={findings} />
        </section>
      )}

      {/* TAB 5: Synthetic Transaction-Flow Reconstruction */}
      {activeTab === 'transactions' && (
        <div className="space-y-6">
          <div className="bg-amber-950/25 border border-amber-500/30 rounded-xl p-3 text-xs text-amber-200">
            Simulated / Synthetic Reconstruction: Rebuilt deterministically from uploaded CSV statements and
            structured transfer lines. Not connected to NPCI, banks, or live payment systems.
          </div>

          <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Sum of Reconstructed Hops</p>
              <p className="text-xl font-bold font-mono text-cyan-300 tabular-nums mt-1">
                ₹{txSummary.totalTransferredInr.toLocaleString('en-IN')}
              </p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Highest Claimed Amount</p>
              <p className="text-xl font-bold font-mono text-white tabular-nums mt-1">
                ₹{txSummary.highestClaimedAmountInr.toLocaleString('en-IN')}
              </p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Arithmetic Delta</p>
              <p
                className={`text-xl font-bold font-mono tabular-nums mt-1 ${
                  txSummary.hasMismatch ? 'text-rose-300' : 'text-emerald-300'
                }`}
              >
                ₹{txSummary.arithmeticDeltaInr.toLocaleString('en-IN')}
              </p>
            </div>
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
              <p className="text-xs text-slate-400">Duplicate UTR Refs</p>
              <p className="text-xl font-bold font-mono text-amber-300 tabular-nums mt-1">
                {txSummary.duplicateRefs.length}
              </p>
            </div>
          </section>

          {txSummary.hops.length === 0 ? (
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-8 text-center text-sm text-slate-400">
              No structured transfer rows available yet. Upload a CSV bank statement with columns
              <span className="font-mono text-slate-200"> date,from,to,amount,reference</span> inside Evidence Vault.
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-5 bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5">
                <h3 className="text-sm font-semibold text-white mb-4">Hop Amounts (INR)</h3>
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={txChartData} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1d2b44" />
                      <XAxis dataKey="hop" stroke="#94a3b8" fontSize={11} />
                      <YAxis stroke="#94a3b8" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0b1220',
                          border: '1px solid #263858',
                          borderRadius: '8px',
                          color: '#f1f5f9',
                          fontSize: '12px',
                        }}
                      />
                      <Bar dataKey="amount" name="Amount (INR)" fill="#22d3ee" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="lg:col-span-7 bg-[#0d1424] border border-[#1d2b44] rounded-xl overflow-hidden">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-[#0b1220] text-slate-400 border-b border-[#1d2b44]">
                    <tr>
                      <th className="py-3 px-3">Date</th>
                      <th className="py-3 px-3">From → To</th>
                      <th className="py-3 px-3">Ref / UTR</th>
                      <th className="py-3 px-3 text-right">Amount</th>
                      <th className="py-3 px-3">Source EV</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#172236]">
                    {txSummary.hops.map((h) => (
                      <tr key={h.findingId} className="hover:bg-[#111b2e]">
                        <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                          {h.eventDate || 'N/A'}
                        </td>
                        <td className="py-2.5 px-3 text-slate-100 font-mono break-all">
                          {h.fromAccount} → {h.toAccount}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-amber-300 whitespace-nowrap">
                          {h.referenceId}
                          {txSummary.duplicateRefs.includes(h.referenceId) ? ' (dup)' : ''}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono text-white tabular-nums">
                          ₹{h.amountInr.toLocaleString('en-IN')}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-cyan-400 whitespace-nowrap">
                          {h.primaryEvidenceId}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 6: Missing-Evidence Checklist & Contradictions */}
      {activeTab === 'checks' && (
        <div className="space-y-6">
          <section className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Contradiction Detection — Side-by-Side Sources</h2>
              <p className="text-xs text-slate-400">
                Deterministic cross-document checks comparing verbatim excerpts for amount mismatches, conflicting dates, duplicate UTRs, and diverging phone references.
              </p>
            </div>
            {contradictionComparisons.length === 0 ? (
              <p className="text-xs text-slate-400">No contradictions detected across current evidence items.</p>
            ) : (
              <ul className="space-y-4" data-testid="contradiction-list">
                {contradictionComparisons.map((item) => (
                  <li
                    key={item.findingId}
                    className="bg-[#070b14] border border-rose-500/25 rounded-lg p-4 space-y-3"
                  >
                    <div className="flex items-start gap-2.5">
                      <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
                      <div className="space-y-1 min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <p className="text-xs font-semibold text-white">{item.title}</p>
                          <span className="font-mono text-[10px] uppercase text-rose-300">
                            {item.severity} · {item.conflictType.replace('_', ' ')}
                          </span>
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">{item.description}</p>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {[
                        { heading: 'Source A', ref: item.primarySource },
                        { heading: 'Source B', ref: item.secondarySource },
                      ].map(({ heading, ref }) => (
                        <div
                          key={heading}
                          className="bg-[#0d1424] border border-[#1d2b44] rounded-lg p-3 space-y-1.5 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-slate-300">{heading}</span>
                            {ref ? (
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedEvidenceId(ref.evidenceId);
                                  setActiveTab('vault');
                                }}
                                className="font-mono text-[11px] text-cyan-400 hover:text-cyan-300 underline decoration-cyan-500/40 cursor-pointer"
                              >
                                {ref.evidenceId}
                              </button>
                            ) : (
                              <span className="font-mono text-[11px] text-slate-500">Not available</span>
                            )}
                          </div>
                          {ref ? (
                            <>
                              <div className="text-slate-200 font-medium truncate">{ref.label}</div>
                              <div className="font-mono text-[11px] text-slate-400 tabular-nums">
                                {ref.fileName} · {ref.eventDate}
                              </div>
                              <p className="text-[11px] text-slate-300 bg-[#070b14] border border-[#182438] rounded p-2 font-tamil leading-relaxed break-words">
                                {ref.excerpt}
                              </p>
                            </>
                          ) : (
                            <p className="text-[11px] text-slate-500">No secondary source linked.</p>
                          )}
                        </div>
                      ))}
                    </div>

                    <p className="text-[11px] text-slate-400">
                      Verification step: {item.resolutionHint}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Missing-Evidence Recommendations</h2>
              <p className="text-xs text-slate-400">
                Actionable suggestions for unattached corroborating records. Recommendations never assert unverified facts or imply guilt.
              </p>
            </div>
            {missingFindings.length === 0 ? (
              <p className="text-xs text-slate-400">No missing-evidence recommendations flagged.</p>
            ) : (
              <ul className="space-y-3" data-testid="missing-evidence-list">
                {missingFindings.map((item) => (
                  <li
                    key={item.findingId}
                    className="bg-[#070b14] border border-[#1d2b44] rounded-lg p-3.5 flex items-start gap-3"
                  >
                    <input
                      type="checkbox"
                      checked={item.resolved}
                      disabled={!canEdit}
                      onChange={(e) => onToggleFinding(item.findingId, e.target.checked)}
                      aria-label={`Mark "${item.title}" resolved`}
                      className="mt-1 h-4 w-4 accent-cyan-400 cursor-pointer"
                    />
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 text-xs flex-wrap">
                        <span className={`font-semibold ${item.resolved ? 'line-through text-slate-400' : 'text-white'}`}>
                          {item.title}
                        </span>
                        <span className="font-mono text-[10px] text-amber-300 uppercase">{item.severity}</span>
                      </div>
                      <p className="text-xs text-slate-400 leading-relaxed">{item.description}</p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}

      {/* TAB 7: Citation-Grounded Reports */}
      {activeTab === 'reports' && (
        <div className="space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Citation-Grounded Reports</h2>
              <p className="text-xs text-slate-400">
                Separates verified facts, tentative AI hypotheses, and unresolved questions. Never asserts guilt.
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                disabled={aiBusy || !canEdit || evidence.length === 0}
                onClick={() => handleReportGen('gemini')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold cursor-pointer"
              >
                <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                {aiBusy ? 'Generating...' : 'Generate via Gemini'}
              </button>
              <button
                type="button"
                disabled={aiBusy || !canEdit || evidence.length === 0}
                onClick={() => handleReportGen('deterministic')}
                className="px-3.5 py-2 rounded-lg bg-[#142038] hover:bg-[#1e2f4f] disabled:opacity-50 border border-[#283b5c] text-slate-200 text-xs font-medium cursor-pointer"
              >
                Generate Template Report
              </button>
            </div>
          </div>

          {!latestReport ? (
            <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-8 text-center text-sm text-slate-400">
              No report generated yet for this case. Run Gemini Analysis or Template Report above.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#1d2b44] pb-3">
                  <div>
                    <h3 className="text-base font-semibold text-white">{latestReport.title}</h3>
                    <p className="text-xs text-slate-400 font-mono">
                      Source: {latestReport.generatedBy === 'gemini_server' ? 'Server-Side Gemini' : 'Deterministic Template'} ·{' '}
                      {latestReport.citationsCount} citation(s) · {latestReport.createdAt.slice(0, 10)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    {reports.length > 1 && (
                      <select
                        value={latestReport.reportId}
                        onChange={(e) => setSelectedReportId(e.target.value)}
                        aria-label="Select saved report version"
                        className="px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-lg text-xs text-slate-200 outline-none focus:border-cyan-400"
                      >
                        {reports.map((rep, idx) => (
                          <option key={rep.reportId} value={rep.reportId}>
                            {idx === 0 ? 'Latest: ' : ''}
                            {rep.generatedBy === 'gemini_server' ? 'Gemini' : 'Template'} ({rep.createdAt.slice(0, 16).replace('T', ' ')})
                          </option>
                        ))}
                      </select>
                    )}
                    <button
                      type="button"
                      onClick={() => setShowPrintPreview(true)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-medium cursor-pointer"
                    >
                      <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                      Print / PDF Dossier
                    </button>
                    <button
                      type="button"
                      onClick={() => void exportCasePrintableHtml(bundle)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#16233b] hover:bg-[#1f3152] text-slate-200 text-xs font-medium cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />
                      Download HTML
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="bg-[#070b14] border border-[#1a263b] rounded-lg p-4 space-y-1.5">
                    <h4 className="text-xs font-semibold text-white">English Summary</h4>
                    <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-wrap">{latestReport.summaryEn}</p>
                  </div>
                  <div className="bg-[#070b14] border border-[#1a263b] rounded-lg p-4 space-y-1.5">
                    <h4 className="text-xs font-semibold text-white">Tamil Summary (தமிழ் சுருக்கம்)</h4>
                    <p className="text-xs text-slate-200 font-tamil whitespace-pre-wrap">{latestReport.summaryTa}</p>
                  </div>
                </div>

                <div className="bg-[#070b14] border border-cyan-500/25 rounded-lg p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <h4 className="text-xs font-semibold text-cyan-300">Verified Facts (Evidence-ID Cited)</h4>
                    {reportCitationAudit && (
                      <span
                        data-testid="report-citation-audit"
                        className={`font-mono text-[11px] tabular-nums ${
                          reportCitationAudit.ungroundedClaims === 0
                            ? 'text-emerald-400'
                            : 'text-amber-300'
                        }`}
                      >
                        {reportCitationAudit.groundedClaims}/{reportCitationAudit.totalClaims} claims grounded in valid Evidence IDs
                      </span>
                    )}
                  </div>
                  <pre className="text-xs text-slate-200 whitespace-pre-wrap font-mono leading-relaxed">
                    {latestReport.verifiedFactsText}
                  </pre>
                  {reportCitationAudit && reportCitationAudit.ungroundedClaims > 0 && (
                    <p className="text-[11px] text-amber-300 pt-1 border-t border-[#182438]">
                      Warning: {reportCitationAudit.ungroundedClaims} factual line(s) lack a valid Evidence ID citation
                      {reportCitationAudit.invalidCitationIds.length > 0
                        ? ` (unknown IDs: ${reportCitationAudit.invalidCitationIds.join(', ')})`
                        : ''}
                      . Treat uncited lines as unverified.
                    </p>
                  )}
                </div>

                <div className="bg-[#070b14] border border-violet-500/25 rounded-lg p-4 space-y-1.5">
                  <h4 className="text-xs font-semibold text-violet-300">AI-Generated Hypotheses (Tentative / Unverified — Separate from Facts)</h4>
                  <pre className="text-xs text-slate-300 whitespace-pre-wrap font-sans leading-relaxed">
                    {latestReport.aiHypothesesText}
                  </pre>
                </div>

                <div className="bg-[#070b14] border border-amber-500/25 rounded-lg p-4 space-y-1.5">
                  <h4 className="text-xs font-semibold text-amber-300">Unresolved Questions & Missing-Evidence Recommendations</h4>
                  <pre className="text-xs text-slate-300 whitespace-pre-wrap font-sans leading-relaxed">
                    {latestReport.unresolvedQuestionsText}
                  </pre>
                </div>

                <p className="text-[11px] text-slate-400 italic">
                  Uncertainty & Scope Note: {latestReport.uncertaintyNote} {isDemoMode ? '(Demo workspace)' : ''}
                </p>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 8: Investigation Copilot */}
      {activeTab === 'copilot' && (
        <InvestigationCopilot
          bundle={bundle}
          messages={copilotMessages}
          role={role}
          geminiConfigured={geminiConfigured}
          onAskCopilot={onAskCopilot}
          onOpenEvidence={(evId) => {
            setSelectedEvidenceId(evId);
            setActiveTab('vault');
          }}
          onSaveAsReport={async (question, msg) => {
            const res = await onSaveCopilotReport(question, msg);
            if (res.report) {
              setSelectedReportId(res.report.reportId);
            }
            return res;
          }}
          onClearHistory={onClearCopilotHistory}
        />
      )}

      <PrintReportPreviewModal
        open={showPrintPreview}
        bundle={bundle}
        onClose={() => setShowPrintPreview(false)}
      />
    </div>
  );
}
