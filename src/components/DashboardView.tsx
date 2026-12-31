import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { FolderOpen, Search, Database, Trash2, RotateCcw, Compass } from 'lucide-react';
import { CaseCategory, CaseStatus, InvestigationCase } from '../shared/types';

interface DashboardViewProps {
  cases: InvestigationCase[];
  isDemoMode: boolean;
  loading: boolean;
  onSelectCase: (caseId: string) => void;
  onOpenNewCase: () => void;
  onSeedDemoCases: () => void;
  onDeleteCase: (caseId: string) => void;
  onOpenJudgeGuide?: () => void;
  onResetDemo?: () => void;
  canMutate: boolean;
}

const CATEGORY_LABELS: Record<CaseCategory, string> = {
  upi_phishing: 'UPI Phishing',
  job_scam: 'Job Scam',
  account_takeover: 'Account Takeover',
  investment_fraud: 'Investment Fraud',
  sim_swap: 'SIM Swap',
  other: 'Other',
};

const STATUS_LABELS: Record<CaseStatus, string> = {
  intake: 'Intake',
  analyzing: 'Analyzing',
  review: 'Under Review',
  closed: 'Closed',
};

export function DashboardView({
  cases,
  isDemoMode,
  loading,
  onSelectCase,
  onOpenNewCase,
  onSeedDemoCases,
  onDeleteCase,
  onOpenJudgeGuide,
  onResetDemo,
  canMutate,
}: DashboardViewProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | CaseStatus>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | CaseCategory>('all');

  const filteredCases = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return cases.filter((c) => {
      if (statusFilter !== 'all' && c.status !== statusFilter) return false;
      if (categoryFilter !== 'all' && c.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        c.caseNumber.toLowerCase().includes(q) ||
        c.title.toLowerCase().includes(q) ||
        c.summaryEn.toLowerCase().includes(q)
      );
    });
  }, [cases, searchTerm, statusFilter, categoryFilter]);

  const metrics = useMemo(() => {
    const totalEvidence = cases.reduce((s, c) => s + c.evidenceCount, 0);
    const totalMissing = cases.reduce((s, c) => s + c.missingEvidenceCount, 0);
    const totalConflicts = cases.reduce((s, c) => s + c.contradictionCount, 0);
    const totalInr = cases.reduce((s, c) => s + c.totalDisputedAmountInr, 0);
    return { totalEvidence, totalMissing, totalConflicts, totalInr };
  }, [cases]);

  const categoryChartData = useMemo(() => {
    const counts = new Map<string, { name: string; cases: number; amountLakhs: number }>();
    for (const c of cases) {
      const label = CATEGORY_LABELS[c.category];
      const existing = counts.get(label) ?? { name: label, cases: 0, amountLakhs: 0 };
      existing.cases += 1;
      existing.amountLakhs = Math.round((existing.amountLakhs + c.totalDisputedAmountInr / 100000) * 100) / 100;
      counts.set(label, existing);
    }
    return Array.from(counts.values());
  }, [cases]);

  const findingsChartData = useMemo(
    () =>
      cases.slice(0, 6).map((c) => ({
        caseNum: c.caseNumber.replace('TN-CYB-2026-', '#'),
        evidence: c.evidenceCount,
        missing: c.missingEvidenceCount,
        conflicts: c.contradictionCount,
      })),
    [cases]
  );

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Investigation Dashboard</h1>
          <p className="text-sm text-slate-400 mt-1">
            {isDemoMode
              ? 'Synthetic training cases loaded locally. No real citizen or police records are stored.'
              : 'Protected case records synced to your authenticated Cloud Firestore workspace.'}
          </p>
        </div>
        <div className="flex items-center gap-2.5 flex-wrap">
          {onOpenJudgeGuide && (
            <button
              type="button"
              onClick={onOpenJudgeGuide}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#121c30] hover:bg-[#1a2742] border border-cyan-500/35 text-cyan-300 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Compass className="w-3.5 h-3.5" aria-hidden="true" />
              3-Min Judge Guide
            </button>
          )}
          {isDemoMode && onResetDemo && (
            <button
              type="button"
              onClick={onResetDemo}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#121c30] hover:bg-[#1a2742] border border-[#283b5c] text-slate-200 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
              Reset Demo
            </button>
          )}
          {!isDemoMode && (
            <button
              type="button"
              onClick={onSeedDemoCases}
              disabled={!canMutate}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#121c30] hover:bg-[#1a2742] disabled:opacity-50 border border-[#223352] text-slate-200 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Database className="w-4 h-4 text-violet-400" aria-hidden="true" />
              Load Synthetic Cases
            </button>
          )}
        </div>
      </div>

      {/* KPI Summary Strip */}
      <section aria-label="Case Summary Metrics" className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
          <p className="text-xs text-slate-400">Active Cases</p>
          <p className="text-2xl font-bold text-white font-mono tabular-nums mt-1">{cases.length}</p>
          <p className="text-xs text-slate-400 mt-1 tabular-nums">
            {cases.filter((c) => c.status === 'review').length} awaiting review
          </p>
        </div>
        <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
          <p className="text-xs text-slate-400">Vaulted Evidence</p>
          <p className="text-2xl font-bold text-cyan-300 font-mono tabular-nums mt-1">{metrics.totalEvidence}</p>
          <p className="text-xs text-slate-400 mt-1">Vaulted with SHA-256</p>
        </div>
        <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
          <p className="text-xs text-slate-400">Open Flags</p>
          <p className="text-2xl font-bold text-amber-300 font-mono tabular-nums mt-1">
            {metrics.totalMissing + metrics.totalConflicts}
          </p>
          <p className="text-xs text-slate-400 mt-1 tabular-nums">
            {metrics.totalMissing} missing · {metrics.totalConflicts} contradictions
          </p>
        </div>
        <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4">
          <p className="text-xs text-slate-400">Recorded Synthetic Value</p>
          <p className="text-2xl font-bold text-violet-300 font-mono tabular-nums mt-1">
            ₹{Math.round(metrics.totalInr).toLocaleString('en-IN')}
          </p>
          <p className="text-xs text-slate-400 mt-1">Deterministic ledger sum</p>
        </div>
      </section>

      {/* Analytics Charts (Recharts) */}
      {cases.length > 0 && (
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5">
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-sm font-semibold text-white">Evidence vs Flags by Case</h2>
              <span className="text-xs text-slate-400">Counts</span>
            </div>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={findingsChartData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1d2b44" />
                  <XAxis dataKey="caseNum" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b1220',
                      border: '1px solid #263858',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="evidence" name="Evidence" fill="#22d3ee" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="missing" name="Missing Items" fill="#f59e0b" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="conflicts" name="Contradictions" fill="#a78bfa" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-5">
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-sm font-semibold text-white">Disputed Value by Category</h2>
              <span className="text-xs text-slate-400">INR Lakhs</span>
            </div>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryChartData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1d2b44" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b1220',
                      border: '1px solid #263858',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="amountLakhs" name="Value (Lakhs)" fill="#a78bfa" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>
      )}

      {/* Case Register Table */}
      <section className="bg-[#0d1424] border border-[#1d2b44] rounded-xl overflow-hidden">
        <div className="p-4 border-b border-[#1d2b44] flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
            <input
              type="search"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search case number or title..."
              aria-label="Search cases"
              className="w-full pl-9 pr-3 py-2 bg-[#070b14] border border-[#223352] rounded-lg text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 outline-none"
            />
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'all' | CaseStatus)}
              aria-label="Filter cases by status"
              className="px-3 py-2 bg-[#070b14] border border-[#223352] rounded-lg text-xs text-slate-200 focus:border-cyan-400 outline-none"
            >
              <option value="all">All Statuses</option>
              <option value="intake">Intake</option>
              <option value="analyzing">Analyzing</option>
              <option value="review">Under Review</option>
              <option value="closed">Closed</option>
            </select>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as 'all' | CaseCategory)}
              aria-label="Filter cases by category"
              className="px-3 py-2 bg-[#070b14] border border-[#223352] rounded-lg text-xs text-slate-200 focus:border-cyan-400 outline-none"
            >
              <option value="all">All Categories</option>
              {Object.entries(CATEGORY_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <div className="p-6 space-y-3" aria-busy="true" aria-label="Loading cases">
            {[1, 2, 3].map((row) => (
              <div key={row} className="h-11 rounded bg-[#131d31] animate-pulse" />
            ))}
          </div>
        ) : filteredCases.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <FolderOpen className="w-8 h-8 text-slate-500 mx-auto" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-200">
              {cases.length === 0 ? 'No cases in this workspace yet' : 'No cases match the active filters'}
            </p>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              {cases.length === 0
                ? 'Create a synthetic case with pasted text or a TXT/CSV/PDF file, or load the 3 pre-built TN Police training cases.'
                : 'Clear your search query or reset the status/category filters to view all cases.'}
            </p>
            {cases.length === 0 && (
              <div className="flex items-center justify-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={onOpenNewCase}
                  disabled={!canMutate}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold cursor-pointer"
                >
                  Create First Case
                </button>
                <button
                  type="button"
                  onClick={onSeedDemoCases}
                  disabled={!canMutate}
                  className="px-4 py-2 rounded-lg bg-[#141f36] hover:bg-[#1d2d4a] border border-[#283b5c] text-slate-200 text-xs font-medium cursor-pointer"
                >
                  {isDemoMode ? 'Restore Synthetic Cases' : 'Load Synthetic Cases'}
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1d2b44] text-xs font-medium text-slate-400 bg-[#0b1220]">
                  <th className="py-3 px-4">Case</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Evidence</th>
                  <th className="py-3 px-4 text-right">Flags</th>
                  <th className="py-3 px-4 text-right">Value (INR)</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172236] text-sm">
                {filteredCases.map((c) => (
                  <tr key={c.caseId} className="hover:bg-[#111b2e] transition-colors">
                    <td className="py-3 px-4">
                      <button
                        type="button"
                        onClick={() => onSelectCase(c.caseId)}
                        className="text-left group cursor-pointer"
                      >
                        <div className="font-mono text-xs text-cyan-400 tabular-nums">
                          {c.caseNumber}
                          {c.isDemo ? ' · Demo' : ''}
                        </div>
                        <div className="font-medium text-slate-100 group-hover:text-cyan-200 transition-colors">
                          {c.title}
                        </div>
                      </button>
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-300 whitespace-nowrap">
                      {CATEGORY_LABELS[c.category]}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-200 whitespace-nowrap">
                      {STATUS_LABELS[c.status]}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs text-slate-200 tabular-nums">
                      {c.evidenceCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs tabular-nums">
                      <span className={c.contradictionCount > 0 ? 'text-amber-300' : 'text-slate-400'}>
                        {c.missingEvidenceCount}M / {c.contradictionCount}C
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs text-slate-200 tabular-nums">
                      {Math.round(c.totalDisputedAmountInr).toLocaleString('en-IN')}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectCase(c.caseId)}
                          className="px-3 py-1.5 rounded-md bg-[#16233b] hover:bg-[#1f3152] text-cyan-300 text-xs font-medium transition-colors cursor-pointer"
                        >
                          Open
                        </button>
                        {canMutate && (
                          <button
                            type="button"
                            onClick={() => onDeleteCase(c.caseId)}
                            aria-label={`Delete case ${c.caseNumber}`}
                            className="p-1.5 rounded-md text-slate-400 hover:text-rose-400 hover:bg-rose-950/40 transition-colors cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
