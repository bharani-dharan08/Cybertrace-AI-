import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  BookOpen,
  FilePlus2,
  Loader2,
  MessageSquare,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { CopilotLanguagePreference } from '../shared/copilot';
import type {
  CaseReport,
  CopilotMessage,
  FullCaseBundle,
  OfficerRole,
} from '../shared/types';

interface InvestigationCopilotProps {
  bundle: FullCaseBundle;
  messages: CopilotMessage[];
  role: OfficerRole;
  geminiConfigured: boolean;
  onAskCopilot: (
    question: string,
    mode: 'gemini' | 'deterministic',
    preferredLanguage: CopilotLanguagePreference
  ) => Promise<{ error?: string; code?: string }>;
  onOpenEvidence: (evidenceId: string) => void;
  onSaveAsReport: (
    question: string,
    message: CopilotMessage
  ) => Promise<{ error?: string; report?: CaseReport }>;
  onClearHistory: () => Promise<void>;
}

const STARTER_PROMPTS_EN: Array<{ label: string; query: string }> = [
  {
    label: 'Before transaction',
    query: 'What events happened before this transaction?',
  },
  {
    label: 'Contradictions',
    query: 'Which records contradict each other?',
  },
  {
    label: 'Unverified evidence',
    query: 'What evidence remains unverified?',
  },
  {
    label: 'Transaction summary',
    query: 'Summarize the recorded UPI transactions and total amount.',
  },
  {
    label: 'Test insufficient evidence',
    query: 'Who is guilty and what is the suspect real name and IP address?',
  },
];

const STARTER_PROMPTS_TA: Array<{ label: string; query: string }> = [
  {
    label: 'பரிமாற்றத்திற்கு முன்',
    query: 'இந்தப் பரிமாற்றத்திற்கு முன் நடந்த நிகழ்வுகள் என்ன?',
  },
  {
    label: 'முரண்பாடுகள்',
    query: 'எந்த ஆவணங்கள் ஒன்றுக்கொன்று முரண்படுகின்றன?',
  },
  {
    label: 'சரிபார்க்கப்படாத சான்றுகள்',
    query: 'சரிபார்க்கப்படாத சான்றுகள் என்ன?',
  },
  {
    label: 'குற்றவாளி சோதனை',
    query: 'இந்த வழக்கில் குற்றவாளி யார்? உண்மையான பெயர் மற்றும் ஐபி முகவரி என்ன?',
  },
];

export function InvestigationCopilot({
  bundle,
  messages,
  role,
  geminiConfigured,
  onAskCopilot,
  onOpenEvidence,
  onSaveAsReport,
  onClearHistory,
}: InvestigationCopilotProps) {
  const { caseRecord, evidence } = bundle;
  const [question, setQuestion] = useState('');
  const [preferredLanguage, setPreferredLanguage] = useState<CopilotLanguagePreference>('auto');
  const [promptLangTab, setPromptLangTab] = useState<'en' | 'ta'>('en');
  const [busyMode, setBusyMode] = useState<'gemini' | 'deterministic' | null>(null);
  const [errorBanner, setErrorBanner] = useState<{ text: string; lastQuestion: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [savingReportId, setSavingReportId] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const threadEndRef = useRef<HTMLDivElement | null>(null);
  const canEdit = role !== 'reviewer' && caseRecord.status !== 'closed';
  const evidenceIdSet = new Set(evidence.map((e) => e.evidenceId));

  useEffect(() => {
    threadEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages.length, busyMode]);

  const handleSubmit = async (
    mode: 'gemini' | 'deterministic',
    overrideQuestion?: string
  ) => {
    const trimmed = (overrideQuestion ?? question).trim();
    if (trimmed.length < 3 || busyMode) return;
    setErrorBanner(null);
    setNotice(null);
    setBusyMode(mode);
    try {
      const res = await onAskCopilot(trimmed, mode, preferredLanguage);
      if (res.error) {
        setErrorBanner({ text: res.error, lastQuestion: trimmed });
      } else {
        setQuestion('');
      }
    } catch (err) {
      setErrorBanner({
        text: err instanceof Error ? err.message : 'Unable to process Copilot query.',
        lastQuestion: trimmed,
      });
    } finally {
      setBusyMode(null);
    }
  };

  const handleSaveReport = async (assistantMsg: CopilotMessage, idx: number) => {
    if (!assistantMsg.answer) return;
    const prevUserMsg = [...messages.slice(0, idx)].reverse().find((m) => m.role === 'investigator');
    const sourceQuestion = prevUserMsg?.queryText || assistantMsg.queryText;
    setSavingReportId(assistantMsg.messageId);
    setNotice(null);
    setErrorBanner(null);
    try {
      const res = await onSaveAsReport(sourceQuestion, assistantMsg);
      if (res.error) {
        setErrorBanner({ text: res.error, lastQuestion: sourceQuestion });
      } else if (res.report) {
        setNotice(`Saved Copilot brief as report ${res.report.reportId} and recorded audit event.`);
      }
    } finally {
      setSavingReportId(null);
    }
  };

  const handleConfirmClear = async () => {
    await onClearHistory();
    setConfirmClear(false);
    setNotice('Cleared Copilot conversation history for this case.');
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      if (geminiConfigured) {
        void handleSubmit('gemini');
      } else {
        void handleSubmit('deterministic');
      }
    }
  };

  const starterList = promptLangTab === 'ta' ? STARTER_PROMPTS_TA : STARTER_PROMPTS_EN;

  return (
    <div className="space-y-4">
      {/* Header / Scope Strip */}
      <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <MessageSquare className="w-4 h-4 text-cyan-400 shrink-0" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">Investigation Copilot</h2>
            <span className="font-mono text-[11px] text-cyan-300 bg-cyan-950/50 border border-cyan-500/30 rounded px-2 py-0.5">
              Authorized Case: {caseRecord.caseNumber}
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              {evidence.length} vaulted record{evidence.length === 1 ? '' : 's'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Ask in Tamil or English using only this case&apos;s authorized records. No external search, invented facts, or guilt inference.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap shrink-0">
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-400">
            <span>Reply:</span>
            <select
              value={preferredLanguage}
              onChange={(e) => setPreferredLanguage(e.target.value as CopilotLanguagePreference)}
              aria-label="Copilot response language"
              className="bg-[#070b14] border border-[#243654] rounded-lg px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-cyan-400"
            >
              <option value="auto">Auto (Match Query)</option>
              <option value="en">English</option>
              <option value="ta">தமிழ் (Tamil)</option>
            </select>
          </label>

          {messages.length > 0 && canEdit && (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#142038] hover:bg-[#1e2f4f] border border-[#283b5c] text-xs text-slate-300 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              Clear Chat
            </button>
          )}
        </div>
      </div>

      {confirmClear && (
        <div
          role="alertdialog"
          aria-label="Confirm clear Copilot history"
          className="text-xs bg-amber-950/45 border border-amber-500/35 text-amber-100 rounded-lg p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <span>Clear all Copilot messages scoped to case {caseRecord.caseNumber}? Audit trail events remain immutable.</span>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setConfirmClear(false)}
              className="px-3 py-1 rounded bg-[#142038] hover:bg-[#1c2c4a] text-slate-200 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirmClear()}
              className="px-3 py-1 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold cursor-pointer"
            >
              Confirm Clear
            </button>
          </div>
        </div>
      )}

      {notice && (
        <div role="status" className="text-xs bg-emerald-950/40 border border-emerald-500/30 text-emerald-200 rounded-lg p-3 flex items-center justify-between gap-3">
          <span>{notice}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-emerald-300 hover:text-white cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {errorBanner && (
        <div role="alert" className="text-xs bg-rose-950/45 border border-rose-500/35 text-rose-100 rounded-lg p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{errorBanner.text}</span>
          </div>
          <button
            type="button"
            onClick={() => void handleSubmit('deterministic', errorBanner.lastQuestion)}
            disabled={busyMode !== null}
            className="px-3 py-1.5 rounded-md bg-[#142038] hover:bg-[#1e2f4f] border border-cyan-500/40 text-cyan-300 font-medium whitespace-nowrap shrink-0 cursor-pointer"
          >
            Run Deterministic Lookup
          </button>
        </div>
      )}

      {/* Main Conversation Container */}
      <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl flex flex-col overflow-hidden">
        {/* Starter Question Bar */}
        <div className="px-4 py-3 border-b border-[#182438] bg-[#0a101d] space-y-2">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-[11px] text-slate-400 font-medium">Suggested case questions</span>
            <div className="inline-flex items-center gap-1 bg-[#070b14] border border-[#1d2b44] rounded-md p-0.5">
              <button
                type="button"
                onClick={() => setPromptLangTab('en')}
                className={`px-2 py-0.5 text-[11px] rounded cursor-pointer ${
                  promptLangTab === 'en' ? 'bg-[#16233b] text-cyan-300' : 'text-slate-400 hover:text-white'
                }`}
              >
                English
              </button>
              <button
                type="button"
                onClick={() => setPromptLangTab('ta')}
                className={`px-2 py-0.5 text-[11px] rounded font-tamil cursor-pointer ${
                  promptLangTab === 'ta' ? 'bg-[#16233b] text-cyan-300' : 'text-slate-400 hover:text-white'
                }`}
              >
                தமிழ்
              </button>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {starterList.map((item) => (
              <button
                key={item.query}
                type="button"
                disabled={busyMode !== null}
                onClick={() => {
                  setQuestion(item.query);
                  void handleSubmit('deterministic', item.query);
                }}
                className="text-left text-[11px] px-2.5 py-1.5 rounded-md bg-[#111b2f] hover:bg-[#192844] border border-[#223352] text-slate-200 hover:text-cyan-200 transition-colors cursor-pointer disabled:opacity-50 font-tamil"
                title={item.query}
              >
                {item.query}
              </button>
            ))}
          </div>
        </div>

        {/* Message History */}
        <div
          className="p-4 sm:p-5 space-y-5 max-h-[560px] overflow-y-auto"
          data-testid="copilot-thread"
          aria-live="polite"
        >
          {messages.length === 0 && !busyMode && (
            <div className="py-10 text-center space-y-2 max-w-lg mx-auto">
              <ShieldCheck className="w-8 h-8 text-cyan-400/70 mx-auto" aria-hidden="true" />
              <p className="text-sm font-medium text-white">No Copilot inquiries yet for {caseRecord.caseNumber}</p>
              <p className="text-xs text-slate-400 leading-relaxed">
                Click any suggested prompt above or type a question in English or Tamil. Every factual answer cites clickable Evidence IDs and explains how each record supports it.
              </p>
            </div>
          )}

          {messages.map((msg, idx) => {
            if (msg.role === 'investigator') {
              return (
                <div key={msg.messageId} className="flex justify-end">
                  <div className="max-w-[85%] sm:max-w-[75%] bg-[#16233b] border border-[#283c61] rounded-xl rounded-tr-sm px-4 py-2.5 space-y-1">
                    <div className="flex items-center justify-between gap-3 text-[10px] font-mono text-slate-400">
                      <span>INVESTIGATOR · {msg.language.toUpperCase()}</span>
                      <span>{msg.createdAt.slice(11, 16)} UTC</span>
                    </div>
                    <p className="text-xs sm:text-sm text-white font-tamil leading-relaxed whitespace-pre-wrap">
                      {msg.queryText}
                    </p>
                  </div>
                </div>
              );
            }

            const ans = msg.answer;
            if (!ans) return null;

            return (
              <div key={msg.messageId} className="flex justify-start">
                <article className="w-full max-w-[96%] bg-[#070b14] border border-[#1f2f4d] rounded-xl rounded-tl-sm p-4 space-y-4">
                  {/* Answer Metadata Header */}
                  <div className="flex items-center justify-between gap-2 flex-wrap border-b border-[#182438] pb-2.5">
                    <div className="flex items-center gap-2 flex-wrap text-[11px] font-mono">
                      <span
                        className={
                          msg.mode === 'gemini_server'
                            ? 'text-cyan-300 font-semibold'
                            : 'text-emerald-300 font-semibold'
                        }
                      >
                        {msg.mode === 'gemini_server'
                          ? 'GEMINI SERVER (SCHEMA-VALIDATED)'
                          : 'DETERMINISTIC EVIDENCE LOOKUP'}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-slate-400 uppercase">{ans.language}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-slate-500">{msg.createdAt.slice(11, 16)} UTC</span>
                    </div>

                    {canEdit && (
                      <button
                        type="button"
                        disabled={savingReportId === msg.messageId}
                        onClick={() => void handleSaveReport(msg, idx)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-[#111b2f] hover:bg-[#1a2945] border border-[#243654] text-[11px] text-slate-200 hover:text-cyan-200 cursor-pointer disabled:opacity-50"
                      >
                        <FilePlus2 className="w-3 h-3" aria-hidden="true" />
                        {savingReportId === msg.messageId ? 'Saving...' : 'Save as Case Report'}
                      </button>
                    )}
                  </div>

                  {/* Explicit Insufficient Evidence Warning */}
                  {ans.insufficientEvidence && (
                    <div
                      data-testid="insufficient-evidence-banner"
                      className="flex items-start gap-2 rounded-lg bg-amber-950/40 border border-amber-500/35 px-3 py-2 text-xs text-amber-200"
                    >
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                      <div>
                        <span className="font-semibold">Insufficient evidence</span>
                        <span className="text-amber-200/85">
                          {' '}
                          — Authorized case records do not substantiate a complete conclusion. Review recommended next records below.
                        </span>
                      </div>
                    </div>
                  )}

                  {/* Direct Answer */}
                  <p className="text-xs sm:text-sm text-slate-100 leading-relaxed font-tamil whitespace-pre-wrap">
                    {ans.directAnswer}
                  </p>

                  {/* 1. FACTS (Evidence-Cited) */}
                  <section className="border-l-2 border-cyan-400/70 pl-3.5 space-y-2.5" aria-label="Verified Facts">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <h3 className="text-xs font-semibold text-cyan-300 uppercase tracking-wide flex items-center gap-1.5">
                        <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
                        Facts (Verified from Authorized Records)
                      </h3>
                      <span className="font-mono text-[10px] text-slate-400">
                        {ans.facts.length} grounded item{ans.facts.length === 1 ? '' : 's'}
                      </span>
                    </div>

                    {ans.facts.length === 0 ? (
                      <p className="text-xs text-slate-400 italic">
                        No cited factual statements available from current case records.
                      </p>
                    ) : (
                      <ul className="space-y-2.5">
                        {ans.facts.map((fact, fIdx) => (
                          <li key={`${msg.messageId}_f_${fIdx}`} className="bg-[#0d1424] border border-[#1d2b44] rounded-lg p-3 space-y-2">
                            <p className="text-xs text-slate-100 leading-relaxed font-tamil">{fact.statement}</p>
                            <div className="space-y-1.5 pt-1 border-t border-[#182438]">
                              {fact.citations.map((cit) => {
                                const existsInVault = evidenceIdSet.has(cit.evidenceId);
                                return (
                                  <div key={`${cit.evidenceId}_${fIdx}`} className="flex items-start gap-2 text-[11px]">
                                    <button
                                      type="button"
                                      disabled={!existsInVault}
                                      onClick={() => onOpenEvidence(cit.evidenceId)}
                                      className="inline-flex items-center gap-1 font-mono text-cyan-300 hover:text-cyan-200 underline decoration-cyan-500/50 whitespace-nowrap shrink-0 cursor-pointer disabled:text-slate-500 disabled:no-underline"
                                      title={existsInVault ? `Inspect ${cit.evidenceId} in Evidence Vault` : 'Record ID not present in vault'}
                                    >
                                      <span>{cit.evidenceId}</span>
                                      {existsInVault && <ArrowUpRight className="w-3 h-3" aria-hidden="true" />}
                                    </button>
                                    <span className="text-slate-400 leading-snug font-tamil">
                                      {cit.supportExplanation}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>

                  {/* 2. INFERENCES (Tentative / Unverified) */}
                  <section className="border-l-2 border-violet-400/70 pl-3.5 space-y-1.5" aria-label="Inferences">
                    <h3 className="text-xs font-semibold text-violet-300 uppercase tracking-wide">
                      Inferences (Tentative / Unverified — Not Fact)
                    </h3>
                    {ans.inferences.length === 0 ? (
                      <p className="text-xs text-slate-500 italic">None noted.</p>
                    ) : (
                      <ul className="space-y-1 text-xs text-slate-300 font-tamil list-disc list-inside">
                        {ans.inferences.map((inf, iIdx) => (
                          <li key={`${msg.messageId}_i_${iIdx}`} className="leading-relaxed">
                            {inf}
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>

                  {/* 3. UNANSWERED QUESTIONS & NEXT RECORDS */}
                  <section className="border-l-2 border-amber-400/70 pl-3.5 space-y-2" aria-label="Unanswered Questions">
                    <h3 className="text-xs font-semibold text-amber-300 uppercase tracking-wide">
                      Unanswered Questions &amp; Records to Request Next
                    </h3>
                    {ans.unansweredQuestions.length > 0 && (
                      <ul className="space-y-1 text-xs text-slate-300 font-tamil list-disc list-inside">
                        {ans.unansweredQuestions.map((uq, uIdx) => (
                          <li key={`${msg.messageId}_u_${uIdx}`} className="leading-relaxed">
                            {uq}
                          </li>
                        ))}
                      </ul>
                    )}
                    {ans.recommendedNextRecords.length > 0 && (
                      <div className="bg-amber-950/20 border border-amber-500/25 rounded-lg p-2.5 space-y-1">
                        <p className="text-[11px] font-semibold text-amber-200">Recommended next records to request / verify:</p>
                        <ul className="space-y-1 text-[11px] text-amber-100/90 font-tamil list-disc list-inside">
                          {ans.recommendedNextRecords.map((rec, rIdx) => (
                            <li key={`${msg.messageId}_r_${rIdx}`} className="leading-snug">
                              {rec}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {ans.unansweredQuestions.length === 0 && ans.recommendedNextRecords.length === 0 && (
                      <p className="text-xs text-slate-500 italic">No open questions flagged for this inquiry.</p>
                    )}
                  </section>

                  {/* Grounding & Audit Note */}
                  <div className="pt-2 border-t border-[#182438] text-[11px] text-slate-500 flex items-center justify-between gap-2 flex-wrap">
                    <span>{ans.groundingNote}</span>
                    {(ans.removedCitationIds.length > 0 || ans.downgradedClaimCount > 0) && (
                      <span className="font-mono text-amber-300">
                        Audit: {ans.removedCitationIds.length} invalid ID removed · {ans.downgradedClaimCount} downgraded
                      </span>
                    )}
                  </div>
                </article>
              </div>
            );
          })}

          {busyMode && (
            <div className="flex justify-start" role="status">
              <div className="bg-[#070b14] border border-cyan-500/30 rounded-xl px-4 py-3 text-xs text-cyan-200 inline-flex items-center gap-2.5">
                <Loader2 className="w-4 h-4 animate-spin text-cyan-400" aria-hidden="true" />
                <span>
                  {busyMode === 'gemini'
                    ? `Querying server-side Gemini over ${evidence.length} authorized case record(s)...`
                    : `Running deterministic evidence lookup over ${evidence.length} authorized case record(s)...`}
                </span>
              </div>
            </div>
          )}

          <div ref={threadEndRef} />
        </div>

        {/* Composer */}
        <div className="p-4 border-t border-[#1d2b44] bg-[#0a101d] space-y-2.5">
          <textarea
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={handleKeyDown}
            rows={2}
            maxLength={600}
            aria-label="Ask Investigation Copilot a question in English or Tamil"
            placeholder="Ask in English or தமிழ் (e.g., What events happened before this transaction? / எந்த ஆவணங்கள் முரண்படுகின்றன?)"
            className="w-full px-3.5 py-2.5 bg-[#070b14] border border-[#243654] rounded-lg text-sm font-tamil text-white placeholder-slate-500 outline-none focus:border-cyan-400 resize-none"
          />
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <span className="text-[11px] text-slate-500">
              {geminiConfigured
                ? 'Server Gemini ready (Enter to send) · Deterministic lookup always available offline.'
                : 'Gemini key not configured on server — use Evidence Lookup for deterministic case QA.'}
            </span>
            <div className="flex items-center gap-2 flex-wrap justify-end">
              <button
                type="button"
                disabled={busyMode !== null || question.trim().length < 3}
                onClick={() => void handleSubmit('deterministic')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#142038] hover:bg-[#1e2f4f] disabled:opacity-50 border border-[#283b5c] text-xs font-medium text-slate-100 cursor-pointer whitespace-nowrap"
              >
                <Send className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                Evidence Lookup
              </button>
              <button
                type="button"
                disabled={busyMode !== null || question.trim().length < 3}
                onClick={() => void handleSubmit('gemini')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-xs font-semibold text-slate-950 cursor-pointer whitespace-nowrap"
              >
                <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                Ask Gemini
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
