import { useMemo, useState } from 'react';
import {
  ArrowRight,
  ArrowUpDown,
  ChevronDown,
  FileText,
  GitBranch,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { buildChronologicalTimelineGroups } from '../shared/forensics';
import {
  ChronologicalEvent,
  ChronologicalFilterType,
  ChronologicalSortOrder,
  EvidenceItem,
  InvestigationFinding,
} from '../shared/types';

interface ChronologicalTimelineProps {
  evidence: EvidenceItem[];
  findings: InvestigationFinding[];
  onOpenEvidence: (evidenceId: string) => void;
  onOpenTransactions: () => void;
  onOpenGraph: () => void;
  onGoToVault: () => void;
}

const SOURCE_TYPE_LABELS: Record<EvidenceItem['sourceType'], string> = {
  pasted_text: 'Pasted Text',
  txt_upload: 'TXT Upload',
  csv_upload: 'CSV Statement',
  pdf_upload: 'PDF Extract',
  bank_statement: 'Bank Ledger',
  chat_log: 'Chat / SMS Log',
};

export function ChronologicalTimeline({
  evidence,
  findings,
  onOpenEvidence,
  onOpenTransactions,
  onOpenGraph,
  onGoToVault,
}: ChronologicalTimelineProps) {
  const [typeFilter, setTypeFilter] = useState<ChronologicalFilterType>('all');
  const [sortOrder, setSortOrder] = useState<ChronologicalSortOrder>('asc');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());

  const evidenceIdSet = useMemo(
    () => new Set(evidence.map((ev) => ev.evidenceId)),
    [evidence]
  );

  const result = useMemo(
    () =>
      buildChronologicalTimelineGroups({
        evidence,
        findings,
        typeFilter,
        sortOrder,
        searchQuery,
      }),
    [evidence, findings, typeFilter, sortOrder, searchQuery]
  );

  const visibleIds = useMemo(
    () => result.groups.flatMap((g) => g.events.map((e) => e.id)),
    [result.groups]
  );

  const allVisibleExpanded =
    visibleIds.length > 0 && visibleIds.every((id) => expandedIds.has(id));

  const toggleEvent = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleToggleExpandAll = () => {
    if (allVisibleExpanded) {
      setExpandedIds((prev) => {
        const next = new Set(prev);
        for (const id of visibleIds) next.delete(id);
        return next;
      });
    } else {
      setExpandedIds((prev) => {
        const next = new Set(prev);
        for (const id of visibleIds) next.add(id);
        return next;
      });
    }
  };

  const handleClearFilters = () => {
    setTypeFilter('all');
    setSearchQuery('');
  };

  const hasAnySourceRecords =
    result.totalEvidenceCount > 0 || result.totalTransactionCount > 0;
  const hasActiveFilter = typeFilter !== 'all' || searchQuery.trim().length > 0;

  return (
    <div className="space-y-5" data-testid="chronological-timeline">
      {/* Control Bar */}
      <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          {/* Segmented Type Filter */}
          <div
            role="group"
            aria-label="Filter timeline event type"
            className="inline-flex items-center gap-1 p-1 bg-[#070b14] border border-[#1d2b44] rounded-lg self-start"
          >
            {(
              [
                {
                  id: 'all',
                  label: `All (${result.totalEvidenceCount + result.totalTransactionCount})`,
                },
                { id: 'evidence', label: `Evidence (${result.totalEvidenceCount})` },
                {
                  id: 'transaction',
                  label: `Transactions (${result.totalTransactionCount})`,
                },
              ] as const
            ).map((opt) => {
              const active = typeFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setTypeFilter(opt.id)}
                  aria-pressed={active}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#16233b] text-cyan-300'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2 flex-wrap flex-1 lg:justify-end">
            {/* Search Input */}
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search label, UTR, account..."
                aria-label="Search timeline events"
                className="w-full pl-8 pr-8 py-1.5 bg-[#070b14] border border-[#243654] rounded-lg text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear timeline search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </div>

            {/* Sort Order Toggle */}
            <button
              type="button"
              onClick={() => setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'))}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#070b14] hover:bg-[#131e33] border border-[#243654] text-xs text-slate-200 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
            >
              <ArrowUpDown className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              {sortOrder === 'asc' ? 'Oldest first' : 'Newest first'}
            </button>

            {/* Expand / Collapse All */}
            {visibleIds.length > 0 && (
              <button
                type="button"
                onClick={handleToggleExpandAll}
                className="px-3 py-1.5 rounded-lg bg-[#070b14] hover:bg-[#131e33] border border-[#243654] text-xs text-slate-200 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
              >
                {allVisibleExpanded ? 'Collapse all' : 'Expand all'}
              </button>
            )}
          </div>
        </div>

        {/* Summary Strip (quiet inline metadata, zero pills) */}
        <div className="flex items-center gap-2 flex-wrap pt-2 border-t border-[#182438] text-xs text-slate-400 tabular-nums">
          <span>
            Showing <span className="text-slate-100 font-medium">{result.visibleCount}</span>{' '}
            {result.visibleCount === 1 ? 'event' : 'events'}
          </span>
          <span aria-hidden="true">·</span>
          <span>{result.dateSpanLabel}</span>
          {result.totalAmountInr > 0 && (
            <>
              <span aria-hidden="true">·</span>
              <span className="font-mono text-amber-300">
                INR {result.totalAmountInr.toLocaleString('en-IN')} across visible transfers
              </span>
            </>
          )}
          <span aria-hidden="true" className="hidden sm:inline">·</span>
          <span className="hidden sm:inline">
            Click any event to inspect details and jump to related tabs
          </span>
        </div>
      </div>

      {/* Empty States */}
      {!hasAnySourceRecords ? (
        <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-10 text-center space-y-3">
          <p className="text-sm font-semibold text-white">No timeline events available yet</p>
          <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
            Add complaint evidence or upload a structured CSV bank statement in the Evidence Vault
            to build the chronological sequence automatically.
          </p>
          <button
            type="button"
            onClick={onGoToVault}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold cursor-pointer"
          >
            Go to Evidence Vault
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      ) : result.groups.length === 0 ? (
        <div className="bg-[#0d1424] border border-[#1d2b44] rounded-xl p-10 text-center space-y-3">
          <p className="text-sm font-semibold text-white">No events match your current filters</p>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Try switching back to All event types or clearing the search term.
          </p>
          {hasActiveFilter && (
            <button
              type="button"
              onClick={handleClearFilters}
              className="px-4 py-2 rounded-lg bg-[#142038] hover:bg-[#1d2d4a] border border-[#283b5c] text-xs text-slate-200 font-medium cursor-pointer"
            >
              Clear filters
            </button>
          )}
        </div>
      ) : (
        /* Date-Grouped Vertical Forensic Spine */
        <div className="space-y-7">
          {result.groups.map((group) => (
            <section
              key={group.dateKey}
              aria-label={`Events on ${group.displayDate}`}
              className="space-y-3"
            >
              {/* Date Group Header */}
              <div className="flex items-baseline justify-between gap-4 border-b border-[#1d2b44] pb-2 flex-wrap">
                <div className="flex items-baseline gap-2.5">
                  <h3 className="text-sm font-semibold text-white">{group.displayDate}</h3>
                  {!group.isUndated && (
                    <span className="font-mono text-xs text-slate-400 tabular-nums">
                      {group.dateKey}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 text-xs text-slate-400 tabular-nums">
                  <span>
                    {group.events.length} {group.events.length === 1 ? 'item' : 'items'}
                  </span>
                  {group.totalAmountInr > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono text-amber-300">
                        INR {group.totalAmountInr.toLocaleString('en-IN')}
                      </span>
                    </>
                  )}
                </div>
              </div>

              {/* Vertical Spine Column */}
              <div className="relative pl-6 sm:pl-8 space-y-3">
                <div
                  aria-hidden="true"
                  className="absolute left-[7px] sm:left-[9px] top-3 bottom-3 w-px bg-[#1d2b44]"
                />

                {group.events.map((evt) => (
                  <TimelineEventCard
                    key={evt.id}
                    event={evt}
                    isExpanded={expandedIds.has(evt.id)}
                    canOpenSourceEvidence={
                      Boolean(evt.sourceEvidenceId) && evidenceIdSet.has(evt.sourceEvidenceId)
                    }
                    onToggle={() => toggleEvent(evt.id)}
                    onOpenEvidence={onOpenEvidence}
                    onOpenTransactions={onOpenTransactions}
                    onOpenGraph={onOpenGraph}
                  />
                ))}
              </div>
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

interface TimelineEventCardProps {
  event: ChronologicalEvent;
  isExpanded: boolean;
  canOpenSourceEvidence: boolean;
  onToggle: () => void;
  onOpenEvidence: (evidenceId: string) => void;
  onOpenTransactions: () => void;
  onOpenGraph: () => void;
}

function TimelineEventCard({
  event,
  isExpanded,
  canOpenSourceEvidence,
  onToggle,
  onOpenEvidence,
  onOpenTransactions,
  onOpenGraph,
}: TimelineEventCardProps) {
  const isEvidence = event.kind === 'evidence';
  const panelId = `panel_${event.id}`;
  const evDetail = event.evidenceDetail;
  const txDetail = event.transactionDetail;

  return (
    <article className="relative">
      {/* Spine Node Marker */}
      <span
        aria-hidden="true"
        className={`w-3 h-3 rounded-full absolute -left-[22px] sm:-left-[28px] top-5 ring-4 ring-[#070b14] ${
          isEvidence ? 'bg-cyan-400' : 'bg-amber-400'
        }`}
      />

      <div
        className={`bg-[#0d1424] border rounded-xl transition-colors ${
          isExpanded
            ? isEvidence
              ? 'border-cyan-500/45'
              : 'border-amber-400/45'
            : 'border-[#1d2b44] hover:border-[#2e4469]'
        }`}
      >
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={isExpanded}
          aria-controls={panelId}
          className="w-full text-left px-4 py-3.5 flex items-start justify-between gap-4 cursor-pointer"
        >
          <div className="space-y-1 min-w-0 flex-1">
            <div className="flex items-center gap-2 text-xs flex-wrap">
              <span
                className={`font-medium ${
                  isEvidence ? 'text-cyan-300' : 'text-amber-300'
                }`}
              >
                {isEvidence ? 'Evidence' : 'Transaction hop'}
              </span>
              {event.displayTime && (
                <>
                  <span aria-hidden="true" className="text-slate-600">
                    ·
                  </span>
                  <span className="font-mono text-slate-300 tabular-nums">
                    {event.displayTime}
                  </span>
                </>
              )}
              {event.sourceEvidenceId && (
                <>
                  <span aria-hidden="true" className="text-slate-600">
                    ·
                  </span>
                  <span className="font-mono text-slate-400">
                    {event.sourceEvidenceId}
                  </span>
                </>
              )}
              {evDetail && (
                <>
                  <span aria-hidden="true" className="text-slate-600">
                    ·
                  </span>
                  <span
                    className={
                      evDetail.integrityStatus === 'verified'
                        ? 'text-emerald-400'
                        : evDetail.integrityStatus === 'mismatch'
                          ? 'text-rose-400'
                          : 'text-amber-300'
                    }
                  >
                    {evDetail.integrityStatus}
                  </span>
                </>
              )}
              {txDetail?.isDuplicateRef && (
                <>
                  <span aria-hidden="true" className="text-slate-600">
                    ·
                  </span>
                  <span className="text-rose-300 font-medium">Duplicate ref</span>
                </>
              )}
            </div>

            <div className="text-sm font-semibold text-white break-words">
              {event.title}
            </div>

            <div className="text-xs text-slate-400 font-mono tabular-nums break-all">
              {event.subtitle}
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0 pt-1">
            {txDetail && (
              <span className="hidden sm:inline font-mono text-sm font-semibold text-amber-200 tabular-nums whitespace-nowrap">
                ₹{txDetail.amountInr.toLocaleString('en-IN')}
              </span>
            )}
            <ChevronDown
              className={`w-4 h-4 text-slate-400 transition-transform duration-150 ${
                isExpanded ? 'rotate-180 text-cyan-300' : ''
              }`}
              aria-hidden="true"
            />
          </div>
        </button>

        {isExpanded && (
          <div
            id={panelId}
            className="px-4 pb-4 pt-3 border-t border-[#182438] space-y-4"
          >
            {evDetail && (
              <>
                <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div>
                    <dt className="text-slate-400">Source Type</dt>
                    <dd className="text-slate-100 mt-0.5">
                      {SOURCE_TYPE_LABELS[evDetail.sourceType]}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">MIME Type</dt>
                    <dd className="font-mono text-slate-200 mt-0.5 break-all">
                      {evDetail.mimeType}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">File Size</dt>
                    <dd className="font-mono text-slate-200 mt-0.5 tabular-nums">
                      {evDetail.sizeBytes.toLocaleString('en-IN')} bytes
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Integrity Status</dt>
                    <dd
                      className={`mt-0.5 font-medium ${
                        evDetail.integrityStatus === 'verified'
                          ? 'text-emerald-400'
                          : evDetail.integrityStatus === 'mismatch'
                            ? 'text-rose-400'
                            : 'text-amber-300'
                      }`}
                    >
                      {evDetail.integrityStatus}
                    </dd>
                  </div>
                </dl>

                <div className="space-y-1">
                  <div className="text-xs text-slate-400">SHA-256 Vault Digest</div>
                  <div className="bg-[#070b14] border border-[#1a263b] rounded-lg px-3 py-2 font-mono text-[11px] text-slate-200 break-all">
                    {evDetail.sha256Hash}
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="text-xs text-slate-400">
                    Extracted Content Preview (Untrusted Data)
                  </div>
                  <pre className="bg-[#070b14] border border-[#1a263b] rounded-lg p-3 text-xs text-slate-300 font-tamil whitespace-pre-wrap break-words max-h-48 overflow-y-auto leading-relaxed">
                    {evDetail.extractedTextSnippet || 'Not available'}
                  </pre>
                  {evDetail.isTruncated && (
                    <p className="text-[11px] text-slate-400">
                      Preview truncated to 480 characters. Open in Evidence Vault for full text.
                    </p>
                  )}
                </div>
              </>
            )}

            {txDetail && (
              <>
                <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div>
                    <dt className="text-slate-400">Reference / UTR</dt>
                    <dd className="font-mono text-amber-300 mt-0.5 break-all">
                      {txDetail.referenceId || 'Not available'}
                      {txDetail.isDuplicateRef ? ' (duplicate)' : ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Amount (INR)</dt>
                    <dd className="font-mono text-white font-semibold mt-0.5 tabular-nums">
                      ₹{txDetail.amountInr.toLocaleString('en-IN')}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Severity</dt>
                    <dd className="text-slate-100 capitalize mt-0.5">
                      {txDetail.severity}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Source Evidence</dt>
                    <dd className="font-mono text-cyan-400 mt-0.5 break-all">
                      {event.sourceEvidenceId || 'Not available'}
                    </dd>
                  </div>
                </dl>

                <div className="space-y-1">
                  <div className="text-xs text-slate-400">Simulated Transfer Route</div>
                  <div className="bg-[#070b14] border border-[#1a263b] rounded-lg px-3 py-2 text-xs font-mono text-slate-100 break-all">
                    {txDetail.fromAccount} → {txDetail.toAccount}
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="text-xs text-slate-400">Notes</div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {txDetail.description || 'Not available'}
                  </p>
                </div>
              </>
            )}

            {/* Jump-to-Tab Links */}
            <div className="flex items-center gap-2 flex-wrap pt-2 border-t border-[#182438]">
              {isEvidence ? (
                <button
                  type="button"
                  onClick={() => onOpenEvidence(event.sourceEvidenceId)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#142038] hover:bg-[#1d2d4a] border border-[#283b5c] text-xs text-cyan-300 font-medium cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  Open in Evidence Vault
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={onOpenTransactions}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#142038] hover:bg-[#1d2d4a] border border-[#283b5c] text-xs text-amber-300 font-medium cursor-pointer"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    Open in Transactions
                  </button>
                  {canOpenSourceEvidence && (
                    <button
                      type="button"
                      onClick={() => onOpenEvidence(event.sourceEvidenceId)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#142038] hover:bg-[#1d2d4a] border border-[#283b5c] text-xs text-cyan-300 font-medium cursor-pointer"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                      Open Source Evidence
                    </button>
                  )}
                </>
              )}
              <button
                type="button"
                onClick={onOpenGraph}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#142038] hover:bg-[#1d2d4a] border border-[#283b5c] text-xs text-slate-200 font-medium cursor-pointer"
              >
                <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                View in Graph
              </button>
            </div>
          </div>
        )}
      </div>
    </article>
  );
}
