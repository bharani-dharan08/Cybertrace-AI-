import {
  CaseCategory,
  CaseReport,
  ChronologicalDateGroup,
  ChronologicalEvent,
  ChronologicalFilterType,
  ChronologicalSortOrder,
  ChronologicalTimelineResult,
  ComplaintLanguage,
  ContradictionComparison,
  ContradictionSourceRef,
  EntityType,
  EvidenceItem,
  ExtractedEntity,
  GraphEdgeData,
  GraphNodeData,
  InvestigationCase,
  InvestigationFinding,
  ReportCitationAudit,
  ReportClaimAuditItem,
  TimelineEntry,
  TransactionFlowSummary,
} from './types';
import { clampText, defangUrl, sanitizeId, type AiAnalysisResponse } from './validation';

/**
 * Deterministic SHA-256 hex digest using Web Crypto API (supported in browsers and Node 20+).
 */
export async function computeSha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const normalized = new Uint8Array(bytes.byteLength);
  normalized.set(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', normalized.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function detectLanguage(text: string): ComplaintLanguage {
  const tamilChars = (text.match(/[\u0B80-\u0BFF]/g) ?? []).length;
  const latinChars = (text.match(/[a-zA-Z]/g) ?? []).length;
  if (tamilChars === 0) return 'en';
  if (latinChars < 20 && tamilChars > 10) return 'ta';
  return tamilChars > 8 ? 'mixed' : 'en';
}

export function normalizeIndianPhone(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (digits.length === 12 && digits.startsWith('91') && /^[6-9]/.test(digits.slice(2))) {
    return `+91-${digits.slice(2)}`;
  }
  if (digits.length === 11 && digits.startsWith('0') && /^[6-9]/.test(digits.slice(1))) {
    return `+91-${digits.slice(1)}`;
  }
  if (digits.length === 10 && /^[6-9]/.test(digits)) {
    return `+91-${digits}`;
  }
  return raw.trim();
}

export function parseInrAmount(raw: string): number {
  const numeric = raw.replace(/[^\d.]/g, '');
  const val = Number.parseFloat(numeric);
  if (!Number.isFinite(val) || val < 0) return 0;
  return Math.round(val * 100) / 100;
}

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) return false;
  if (year < 1970 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

function normalizeTime24(hourRaw: string, minRaw: string, meridiem?: string): string | null {
  let hour = Number(hourRaw);
  const minute = Number(minRaw);
  if (!Number.isInteger(hour) || !Number.isInteger(minute) || minute < 0 || minute > 59) return null;
  if (meridiem) {
    const m = meridiem.toLowerCase();
    if (hour < 1 || hour > 12) return null;
    if (m === 'pm' && hour < 12) hour += 12;
    if (m === 'am' && hour === 12) hour = 0;
  } else if (hour < 0 || hour > 23) {
    return null;
  }
  return `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;
}

export function isAmbiguousDmyDate(raw: string): boolean {
  const match = raw.trim().match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{4})\b/);
  if (!match) return false;
  const first = Number(match[1]);
  const second = Number(match[2]);
  return first >= 1 && first <= 12 && second >= 1 && second <= 12 && first !== second;
}

export function normalizeDateString(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  // YYYY-MM-DD (or YYYY/MM/DD) with optional HH:MM and optional AM/PM
  const isoMatch = trimmed.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[T\s](\d{1,2}):(\d{2})(?::\d{2})?(?:Z|\s*([ap]m))?)?/i);
  if (isoMatch) {
    const [, y, m, d, hh, mm, mer] = isoMatch;
    if (!isValidCalendarDate(Number(y), Number(m), Number(d))) return '';
    const base = `${y}-${m.padStart(2, '0')}-${d.padStart(2, '0')}`;
    if (hh !== undefined && mm !== undefined) {
      const t = normalizeTime24(hh, mm, mer);
      return t ? `${base} ${t}` : base;
    }
    return base;
  }
  // DD/MM/YYYY or DD-MM-YYYY with optional HH:MM and optional AM/PM
  const dmyMatch = trimmed.match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{4})(?:[T\s](\d{1,2}):(\d{2})(?::\d{2})?\s*([ap]m)?)?/i);
  if (dmyMatch) {
    const [, d, m, y, hh, mm, mer] = dmyMatch;
    if (!isValidCalendarDate(Number(y), Number(m), Number(d))) return '';
    const base = `${y}-${m.padStart(2, '0')}-${d.padStart(2, '0')}`;
    if (hh !== undefined && mm !== undefined) {
      const t = normalizeTime24(hh, mm, mer);
      return t ? `${base} ${t}` : base;
    }
    return base;
  }
  return '';
}

function getContextSnippet(text: string, index: number, length: number, note = ''): string {
  const start = Math.max(0, index - 40);
  const end = Math.min(text.length, index + length + 50);
  const excerpt = text.slice(start, end).replace(/\s+/g, ' ').trim();
  const suffix = note ? ` [${note}]` : '';
  return clampText(`${excerpt}${suffix}`, 240);
}

const AMBIGUOUS_ALIASES = new Set([
  'unknown',
  'n/a',
  'na',
  'none',
  'not available',
  'support',
  'admin',
  'officer',
  'user',
  'help',
  'service',
  'desk',
]);

function deterministicEntityId(caseId: string, evidenceId: string, type: EntityType, normalized: string): string {
  const raw = `${caseId}_${evidenceId}_${type}_${normalized.toLowerCase()}`;
  let hash = 5381;
  for (let i = 0; i < raw.length; i++) {
    hash = ((hash << 5) + hash + raw.charCodeAt(i)) >>> 0;
  }
  return sanitizeId(`ent_${type.slice(0, 3)}_${hash.toString(16)}`, 'ent');
}

export function extractEntitiesDeterministic(params: {
  caseId: string;
  ownerId: string;
  evidenceId: string;
  text: string;
  fallbackDate?: string;
  nowIso?: string;
}): ExtractedEntity[] {
  const { caseId, ownerId, evidenceId, text, fallbackDate = '', nowIso = new Date().toISOString() } = params;
  const seen = new Set<string>();
  const entities: ExtractedEntity[] = [];
  const validFallbackDate = normalizeDateString(fallbackDate);

  const pushEntity = (
    type: EntityType,
    rawValue: string,
    normalizedValue: string,
    matchIndex: number,
    amountInr = 0,
    eventTimestamp = validFallbackDate,
    status: ExtractedEntity['status'] = 'extracted',
    ambiguityNote = ''
  ) => {
    const cleanNorm = clampText(normalizedValue.trim(), 230);
    if (!cleanNorm) return;
    const dedupeKey = `${type}::${cleanNorm.toLowerCase()}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);
    entities.push({
      entityId: deterministicEntityId(caseId, evidenceId, type, cleanNorm),
      caseId,
      ownerId,
      type,
      rawValue: clampText(rawValue.trim(), 230),
      normalizedValue: cleanNorm,
      sourceEvidenceId: evidenceId,
      contextSnippet: getContextSnippet(text, matchIndex, rawValue.length, ambiguityNote),
      status,
      eventTimestamp: eventTimestamp.slice(0, 40),
      amountInr,
      createdAt: nowIso,
    });
  };

  // Explicit dates first (flag impossible dates skipped, flag ambiguous DD/MM vs MM/DD dates)
  const dateRegex = /\b(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[T\s]\d{1,2}:\d{2}(?::\d{2})?(?:Z|\s*[ap]m)?)?|\d{1,2}[-/]\d{1,2}[-/]\d{4}(?:[T\s]\d{1,2}:\d{2}(?::\d{2})?\s*[ap]m?)?)\b/gi;
  let firstExplicitDate = validFallbackDate;
  for (const m of text.matchAll(dateRegex)) {
    const raw = m[0];
    const normDate = normalizeDateString(raw);
    if (!normDate) continue;
    const ambiguous = isAmbiguousDmyDate(raw);
    if (!firstExplicitDate) firstExplicitDate = normDate;
    pushEntity(
      'date',
      raw,
      normDate,
      m.index ?? 0,
      0,
      normDate,
      ambiguous ? 'flagged' : 'extracted',
      ambiguous ? 'Ambiguous date: confirm DD/MM vs MM/DD' : ''
    );
  }

  // Indian mobile numbers (+91, 91, 0-prefixed 11-digit, or standalone 10-digit starting 6-9)
  const phoneRegex = /(?<!\d)(?:\+91[\s\-]?|91[\s\-]?|0)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)/g;
  for (const m of text.matchAll(phoneRegex)) {
    const raw = m[0];
    const digits = raw.replace(/\D/g, '');
    const isValidIndianLen =
      digits.length === 10 ||
      (digits.length === 11 && digits.startsWith('0')) ||
      (digits.length === 12 && digits.startsWith('91'));
    if (!isValidIndianLen) continue;
    // Avoid matching 10/12-digit UTR/reference numbers prefixed by payment keywords
    const preceding = text.slice(Math.max(0, (m.index ?? 0) - 12), m.index ?? 0);
    if (/(?:UTR|IMPS|NEFT|REF|TXN|ACC)[:\s#\-]*$/i.test(preceding)) continue;
    const normalized = normalizeIndianPhone(raw);
    const ambiguous = digits.length === 10 && !/(?:phone|call|mobile|sms|whatsapp|number|contact|தொடர்பு|எண்)/i.test(preceding);
    pushEntity(
      'phone',
      raw,
      normalized,
      m.index ?? 0,
      0,
      firstExplicitDate,
      ambiguous ? 'flagged' : 'extracted',
      ambiguous ? 'Confirm phone vs numeric ID' : ''
    );
  }

  // Emails (exclude UPI handles where TLD isn't present)
  const emailRegex = /\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/g;
  for (const m of text.matchAll(emailRegex)) {
    pushEntity('email', m[0], m[0].toLowerCase(), m.index ?? 0, 0, firstExplicitDate);
  }

  // UPI handles / bank accounts (e.g. demo.help@ybl, ACC-XXXX-4410)
  const upiRegex = /\b[a-zA-Z0-9.\-_]{2,48}@(?:okaxis|okicici|oksbi|okhdfcbank|ybl|paytm|ibl|axl|sbi|upi|icici)\b/gi;
  for (const m of text.matchAll(upiRegex)) {
    pushEntity('account', m[0], m[0].toLowerCase(), m.index ?? 0, 0, firstExplicitDate);
  }

  const acctRegex = /\b(?:ACCT|ACC|A\/C)[\s:#\-]*([A-Z0-9\-]{4,24})\b/gi;
  for (const m of text.matchAll(acctRegex)) {
    const normalized = `ACC:${m[1].toUpperCase()}`;
    pushEntity('account', m[0], normalized, m.index ?? 0, 0, firstExplicitDate);
  }

  // URLs (stored normalized without executing; displayed defanged in safe contexts)
  const urlRegex = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
  for (const m of text.matchAll(urlRegex)) {
    const cleaned = m[0].replace(/[.,;:!?)\]]+$/, '');
    pushEntity('url', cleaned, defangUrl(cleaned), m.index ?? 0, 0, firstExplicitDate);
  }

  // Transaction references (UTR, IMPS, NEFT, TXN, UPI ref)
  const txnRegex = /\b(?:UTR|TXN|IMPS|NEFT|REF|UPI(?:\s*REF)?)[\s:#\-]*([A-Z0-9]{8,22})\b/gi;
  for (const m of text.matchAll(txnRegex)) {
    const normalized = m[1].toUpperCase();
    pushEntity('transaction', m[0], normalized, m.index ?? 0, 0, firstExplicitDate);
  }

  // INR amounts
  const amountRegex = /(?:INR|Rs\.?|₹)\s*([0-9][0-9,]*(?:\.\d{1,2})?)/gi;
  for (const m of text.matchAll(amountRegex)) {
    const amountVal = parseInrAmount(m[1]);
    if (amountVal > 0) {
      pushEntity('amount', m[0], `INR ${amountVal.toLocaleString('en-IN')}`, m.index ?? 0, amountVal, firstExplicitDate);
    }
  }

  // Person / handle aliases explicitly marked in synthetic statements (e.g. Handle: @..., Alias: ...)
  const aliasRegex = /(?:alias|handle|telegram|sender\s*name)\s*[:\-]\s*(@?[A-Za-z0-9_]+(?:[.\s_][A-Za-z0-9_]+){0,3})/gi;
  for (const m of text.matchAll(aliasRegex)) {
    const val = m[1].trim().split(/[,\n;]/)[0].trim();
    if (val.length >= 2) {
      const normalizedKey = val.toLowerCase().replace(/^@/, '');
      const ambiguous = val.length < 4 || AMBIGUOUS_ALIASES.has(normalizedKey);
      pushEntity(
        'person_alias',
        m[0],
        val,
        m.index ?? 0,
        0,
        firstExplicitDate,
        ambiguous ? 'flagged' : 'extracted',
        ambiguous ? 'Generic or short alias requires verification' : ''
      );
    }
  }

  return entities;
}

/**
 * Parses CSV or structured bank-statement lines into deterministic synthetic transaction hops.
 * Expected flexible CSV header: date,from,to,amount,reference (order-flexible).
 */
export function extractTransactionHopsFromText(params: {
  caseId: string;
  ownerId: string;
  evidenceId: string;
  text: string;
  fallbackDate?: string;
  nowIso?: string;
}): InvestigationFinding[] {
  const { caseId, ownerId, evidenceId, text, fallbackDate = '', nowIso = new Date().toISOString() } = params;
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const hops: InvestigationFinding[] = [];

  if (lines.length >= 2 && lines[0].includes(',')) {
    const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
    const idxDate = headers.findIndex((h) => h.includes('date') || h.includes('time'));
    const idxFrom = headers.findIndex((h) => h.includes('from') || h.includes('source') || h.includes('sender'));
    const idxTo = headers.findIndex((h) => h.includes('to') || h.includes('dest') || h.includes('beneficiary'));
    const idxAmt = headers.findIndex((h) => h.includes('amount') || h.includes('inr') || h.includes('value'));
    const idxRef = headers.findIndex((h) => h.includes('ref') || h.includes('utr') || h.includes('txn'));

    if (idxFrom !== -1 && idxTo !== -1 && idxAmt !== -1) {
      for (let i = 1; i < lines.length; i++) {
        const cols = lines[i].split(',').map((c) => c.trim());
        if (cols.length < 3) continue;
        const amountInr = parseInrAmount(cols[idxAmt] ?? '0');
        if (amountInr <= 0) continue;
        const fromAccount = clampText(cols[idxFrom] || 'Unknown Source', 110);
        const toAccount = clampText(cols[idxTo] || 'Unknown Destination', 110);
        const referenceId = clampText((idxRef !== -1 ? cols[idxRef] : `ROW-${i}`) || `ROW-${i}`, 90).toUpperCase();
        const eventDate = normalizeDateString(idxDate !== -1 ? cols[idxDate] || fallbackDate : fallbackDate);
        hops.push({
          findingId: sanitizeId(`hop_${evidenceId}_${i}_${referenceId.slice(-6)}`, 'hop'),
          caseId,
          ownerId,
          kind: 'transaction_hop',
          title: `Transfer ${referenceId}: INR ${amountInr.toLocaleString('en-IN')}`,
          description: `Parsed from structured statement row ${i}: ${fromAccount} -> ${toAccount}.`,
          severity: amountInr >= 50_000 ? 'high' : amountInr >= 15_000 ? 'medium' : 'low',
          resolved: false,
          primaryEvidenceId: evidenceId,
          secondaryEvidenceId: '',
          fromAccount,
          toAccount,
          amountInr,
          referenceId,
          eventDate,
          createdAt: nowIso,
          updatedAt: nowIso,
        });
      }
      if (hops.length > 0) return hops;
    }
  }

  // Fallback pattern for explicit structured transfer lines (arrow syntax or explicit handle-to-handle)
  const arrowRegex = /([A-Za-z0-9._\-]+@[A-Za-z0-9._\-]+|ACC[:\-][A-Z0-9\-]+)\s*(?:->|→)\s*([A-Za-z0-9._\-]+@[A-Za-z0-9._\-]+|ACC[:\-][A-Z0-9\-]+)[^\n]{0,80}?(?:INR|Rs\.?|₹)\s*([0-9][0-9,]*(?:\.\d{1,2})?)/gi;
  let seq = 0;
  for (const m of text.matchAll(arrowRegex)) {
    const amountInr = parseInrAmount(m[3]);
    if (amountInr <= 0) continue;
    seq += 1;
    const nearby = text.slice(Math.max(0, (m.index ?? 0) - 20), Math.min(text.length, (m.index ?? 0) + m[0].length + 60));
    const refMatch = nearby.match(/\b(?:UTR|TXN|IMPS|NEFT|REF)[\s:#\-]*([A-Z0-9]{8,22})\b/i);
    const dateMatch = nearby.match(/\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{4})\b/);
    const referenceId = refMatch ? refMatch[1].toUpperCase() : `DERIVED-${evidenceId.slice(-4)}-${seq}`;
    const eventDate = dateMatch ? normalizeDateString(dateMatch[0]) : fallbackDate;

    hops.push({
      findingId: sanitizeId(`hop_${evidenceId}_p${seq}`, 'hop'),
      caseId,
      ownerId,
      kind: 'transaction_hop',
      title: `Transfer ${referenceId}: INR ${amountInr.toLocaleString('en-IN')}`,
      description: `Reconstructed from narrative statement: ${m[1]} -> ${m[2]}.`,
      severity: amountInr >= 50_000 ? 'high' : amountInr >= 15_000 ? 'medium' : 'low',
      resolved: false,
      primaryEvidenceId: evidenceId,
      secondaryEvidenceId: '',
      fromAccount: clampText(m[1], 110),
      toAccount: clampText(m[2], 110),
      amountInr,
      referenceId,
      eventDate,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  }

  return hops;
}

export function reconstructTransactionFlows(
  entities: ExtractedEntity[],
  findings: InvestigationFinding[]
): TransactionFlowSummary {
  const hops = findings
    .filter((f) => f.kind === 'transaction_hop')
    .sort((a, b) => {
      const sa = parseChronologicalStamp(a.eventDate || '');
      const sb = parseChronologicalStamp(b.eventDate || '');
      if (sa.isUndated && !sb.isUndated) return 1;
      if (!sa.isUndated && sb.isUndated) return -1;
      if (sa.sortKey !== sb.sortKey) return sa.sortKey - sb.sortKey;
      const refCmp = a.referenceId.localeCompare(b.referenceId);
      if (refCmp !== 0) return refCmp;
      return a.findingId.localeCompare(b.findingId);
    });

  const seenRefs = new Map<string, number>();
  let totalTransferredInr = 0;
  const accountSet = new Set<string>();

  for (const hop of hops) {
    totalTransferredInr += hop.amountInr;
    if (hop.fromAccount) accountSet.add(hop.fromAccount);
    if (hop.toAccount) accountSet.add(hop.toAccount);
    const refKey = hop.referenceId.toUpperCase();
    seenRefs.set(refKey, (seenRefs.get(refKey) ?? 0) + 1);
  }

  const duplicateRefs = Array.from(seenRefs.entries())
    .filter(([, count]) => count > 1)
    .map(([ref]) => ref);

  const highestClaimedAmountInr = entities
    .filter((e) => e.type === 'amount' && e.amountInr > 0)
    .reduce((max, e) => Math.max(max, e.amountInr), 0);

  const roundedTotal = Math.round(totalTransferredInr * 100) / 100;
  const arithmeticDeltaInr =
    highestClaimedAmountInr > 0 && roundedTotal > 0
      ? Math.round(Math.abs(highestClaimedAmountInr - roundedTotal) * 100) / 100
      : 0;

  return {
    hops,
    totalTransferredInr: roundedTotal,
    highestClaimedAmountInr,
    arithmeticDeltaInr,
    duplicateRefs,
    hasMismatch: arithmeticDeltaInr > 100 && hops.length > 0 && highestClaimedAmountInr > roundedTotal,
    uniqueAccounts: Array.from(accountSet),
  };
}

export function evaluateMissingEvidence(params: {
  caseId: string;
  ownerId: string;
  category: CaseCategory;
  evidence: EvidenceItem[];
  entities: ExtractedEntity[];
  hops: InvestigationFinding[];
  nowIso?: string;
}): InvestigationFinding[] {
  const { caseId, ownerId, category, evidence, entities, hops, nowIso = new Date().toISOString() } = params;
  const items: InvestigationFinding[] = [];
  const combinedText = evidence.map((e) => e.extractedText.toLowerCase()).join(' ');
  const primaryEv = evidence[0]?.evidenceId ?? '';

  const addMissing = (slug: string, title: string, description: string, severity: 'high' | 'medium' | 'low') => {
    items.push({
      findingId: sanitizeId(`miss_${caseId}_${slug}`, 'miss'),
      caseId,
      ownerId,
      kind: 'missing_evidence',
      title,
      description,
      severity,
      resolved: false,
      primaryEvidenceId: primaryEv,
      secondaryEvidenceId: '',
      fromAccount: '',
      toAccount: '',
      amountInr: 0,
      referenceId: '',
      eventDate: '',
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  };

  if (!evidence.some((e) => e.sourceType === 'bank_statement' || e.sourceType === 'csv_upload') && hops.length === 0) {
    addMissing(
      'bank_ledger',
      'Recommendation: Request certified bank / UPI statement export',
      'No structured CSV bank statement or multi-hop UPI ledger is attached. Consider requesting lawful NPCI/bank records to verify debits; do not assume records exist until received.',
      'high'
    );
  }

  if (!entities.some((e) => e.type === 'transaction')) {
    addMissing(
      'utr_refs',
      'Recommendation: Obtain transaction reference (UTR / IMPS / NEFT)',
      'No 12-digit UTR or payment reference number appears in current evidence. Consider obtaining complainant payment receipt screenshots if transfers occurred.',
      'high'
    );
  }

  if (entities.some((e) => e.type === 'phone') && !/cdr|call detail|tower|subscriber|caf/.test(combinedText)) {
    addMissing(
      'telecom_cdr',
      'Recommendation: Consider lawful telecom CDR / CAF preservation',
      'Phone numbers appear in evidence without accompanying Call Detail Records (CDR) or Customer Application Forms (CAF). Request only through lawful nodal officer procedure.',
      'high'
    );
  }

  if (entities.some((e) => e.type === 'url') && !/whois|dns|header|registrar|hosting/.test(combinedText)) {
    addMissing(
      'domain_intel',
      'Recommendation: Preserve URL registration / hosting snapshot',
      'URLs were extracted without an archival WHOIS/DNS snapshot or redirect log. Capturing preservation metadata may clarify infrastructure timelines.',
      'medium'
    );
  }

  if (!/\b(?:1930|ncrp|csr|fir)\b|acknowledg/.test(combinedText)) {
    addMissing(
      'ncrp_ack',
      'Recommendation: Record NCRP 1930 / CSR acknowledgement number',
      'No helpline acknowledgement or station CSR number is recorded yet. Adding one allows audit alignment with any downstream freeze actions.',
      'medium'
    );
  }

  const missingDateEvidence = evidence.filter((ev) => !normalizeDateString(ev.eventDate || ''));
  const missingDateHops = hops.filter((h) => !normalizeDateString(h.eventDate || ''));
  if (missingDateEvidence.length > 0 || missingDateHops.length > 0) {
    addMissing(
      'missing_timestamps',
      'Recommendation: Confirm missing explicit event timestamps',
      `${missingDateEvidence.length} evidence item(s) and ${missingDateHops.length} transaction hop(s) lack a valid explicit timestamp. Verify original file metadata or receipt timestamps rather than assuming upload date.`,
      'medium'
    );
  }

  if (category === 'sim_swap' || category === 'account_takeover') {
    if (!/sim reissue|kyc|ip log|login log|session/.test(combinedText)) {
      addMissing(
        'auth_ip_logs',
        'Recommendation: Request access IP logs and SIM-reissue audit trail',
        'Account takeover / SIM swap reviews typically benefit from timestamped IP access logs and SIM replacement authorization records, subject to lawful availability.',
        'high'
      );
    }
  }

  if (category === 'job_scam' && !/telegram|whatsapp|export|screenshot|apk/.test(combinedText)) {
    addMissing(
      'chat_export',
      'Recommendation: Preserve full messaging chat export',
      'Original message thread export with timestamps and headers is not attached yet. Partial excerpts should be corroborated against full exports where lawfully available.',
      'medium'
    );
  }

  return items;
}

export function detectContradictions(params: {
  caseId: string;
  ownerId: string;
  evidence: EvidenceItem[];
  entities: ExtractedEntity[];
  hops: InvestigationFinding[];
  nowIso?: string;
}): InvestigationFinding[] {
  const { caseId, ownerId, evidence, entities, hops, nowIso = new Date().toISOString() } = params;
  const contradictions: InvestigationFinding[] = [];

  const addConflict = (
    slug: string,
    title: string,
    description: string,
    severity: 'high' | 'medium' | 'low',
    primaryEvidenceId: string,
    secondaryEvidenceId = ''
  ) => {
    contradictions.push({
      findingId: sanitizeId(`con_${caseId}_${slug}`, 'con'),
      caseId,
      ownerId,
      kind: 'contradiction',
      title,
      description,
      severity,
      resolved: false,
      primaryEvidenceId,
      secondaryEvidenceId,
      fromAccount: '',
      toAccount: '',
      amountInr: 0,
      referenceId: '',
      eventDate: '',
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  };

  // 1. Conflicting INR amounts claimed in separate evidence documents vs reconstructed sum
  const amountEntities = entities.filter((e) => e.type === 'amount' && e.amountInr > 0);
  const byEvidenceMax = new Map<string, ExtractedEntity>();
  for (const e of amountEntities) {
    const prev = byEvidenceMax.get(e.sourceEvidenceId);
    if (!prev || e.amountInr > prev.amountInr) {
      byEvidenceMax.set(e.sourceEvidenceId, e);
    }
  }

  const hopTotal = hops.reduce((sum, h) => sum + h.amountInr, 0);
  if (hopTotal > 0 && byEvidenceMax.size >= 1) {
    for (const [evId, ent] of byEvidenceMax.entries()) {
      // Compare non-CSV narrative claims against structured hop sum
      const ev = evidence.find((item) => item.evidenceId === evId);
      if (ev && ev.sourceType !== 'csv_upload' && ev.sourceType !== 'bank_statement') {
        const diff = Math.abs(ent.amountInr - hopTotal);
        if (diff >= 500) {
          const hopEvId = hops[0]?.primaryEvidenceId ?? evId;
          addConflict(
            `amt_${evId}`,
            `Reported amount mismatch (${ent.normalizedValue} vs INR ${hopTotal.toLocaleString('en-IN')})`,
            `Evidence ${ev.label} states ${ent.normalizedValue}, whereas reconstructed transfers total INR ${hopTotal.toLocaleString('en-IN')} (difference: INR ${diff.toLocaleString('en-IN')}). Verify whether an additional transfer occurred outside the attached statement.`,
            diff >= 10_000 ? 'high' : 'medium',
            evId,
            hopEvId
          );
        }
      }
    }
  }

  // 2. Chronology anomaly: transaction recorded before earliest narrative evidence date
  const narrativeDocs = evidence.filter(
    (e) =>
      (e.sourceType === 'pasted_text' || e.sourceType === 'pdf_upload' || e.sourceType === 'txt_upload') &&
      Boolean(normalizeDateString(e.eventDate || ''))
  );
  for (const complaintEv of narrativeDocs) {
    const complaintDate = normalizeDateString(complaintEv.eventDate).slice(0, 10);
    const earlyHop = hops.find((h) => {
      const hd = normalizeDateString(h.eventDate || '').slice(0, 10);
      return Boolean(hd) && hd < complaintDate;
    });
    if (earlyHop) {
      addConflict(
        `date_seq_${earlyHop.findingId.slice(-8)}`,
        'Transfer timestamp precedes reported contact date',
        `${earlyHop.primaryEvidenceId || 'Ledger'} records ${earlyHop.referenceId} on ${earlyHop.eventDate}, earlier than ${complaintEv.evidenceId} (${complaintEv.label}: ${complaintDate}). Confirm timezone, statement posting date, or initial contact date.`,
        'high',
        complaintEv.evidenceId,
        earlyHop.primaryEvidenceId
      );
      break;
    }
  }

  // 2b. Conflicting explicit event dates across separate narrative evidence items
  if (narrativeDocs.length >= 2) {
    const firstDoc = narrativeDocs[0];
    const firstDate = normalizeDateString(firstDoc.eventDate).slice(0, 10);
    const divergingDoc = narrativeDocs.find((d) => {
      const dd = normalizeDateString(d.eventDate).slice(0, 10);
      return dd && dd !== firstDate;
    });
    if (divergingDoc) {
      const secondDate = normalizeDateString(divergingDoc.eventDate).slice(0, 10);
      addConflict(
        `date_div_${firstDoc.evidenceId.slice(-6)}_${divergingDoc.evidenceId.slice(-6)}`,
        `Conflicting event dates across documents (${firstDate} vs ${secondDate})`,
        `${firstDoc.evidenceId} (${firstDoc.label}) lists event date ${firstDate}, whereas ${divergingDoc.evidenceId} (${divergingDoc.label}) lists ${secondDate}. Confirm whether these reflect separate events or a date-reporting discrepancy.`,
        'medium',
        firstDoc.evidenceId,
        divergingDoc.evidenceId
      );
    }
  }

  // 3. Duplicate transaction references appearing across rows or documents (case-insensitive)
  const refCounts = new Map<string, InvestigationFinding[]>();
  for (const h of hops) {
    const key = h.referenceId.trim().toUpperCase();
    if (!key) continue;
    const list = refCounts.get(key) ?? [];
    list.push(h);
    refCounts.set(key, list);
  }
  for (const [ref, group] of refCounts.entries()) {
    if (group.length > 1) {
      const distinctAmounts = new Set(group.map((g) => g.amountInr));
      const distinctRoutes = new Set(group.map((g) => `${g.fromAccount.toLowerCase()}->${g.toAccount.toLowerCase()}`));
      const hasFieldConflict = distinctAmounts.size > 1 || distinctRoutes.size > 1;
      addConflict(
        `dup_ref_${ref.slice(-8)}`,
        hasFieldConflict
          ? `Conflicting duplicate transaction reference ${ref}`
          : `Duplicate transaction reference ${ref}`,
        hasFieldConflict
          ? `Reference ${ref} appears ${group.length} times with differing amounts/accounts (${group
              .map((g) => `INR ${g.amountInr.toLocaleString('en-IN')} ${g.fromAccount}→${g.toAccount} [${g.primaryEvidenceId}]`)
              .join(' vs ')}). Verify against certified bank export.`
          : `Reference ${ref} appears ${group.length} times in reconstructed transfers (${group[0].primaryEvidenceId}${group[1].primaryEvidenceId && group[1].primaryEvidenceId !== group[0].primaryEvidenceId ? ` vs ${group[1].primaryEvidenceId}` : ''}). Confirm whether this is a duplicate export row or a re-posted debit.`,
        hasFieldConflict ? 'high' : 'medium',
        group[0].primaryEvidenceId,
        group[1].primaryEvidenceId
      );
    }
  }

  // 4. Multiple distinct phone numbers cited across different evidence items
  const phoneEntities = entities.filter((e) => e.type === 'phone');
  const uniquePhones = new Set(phoneEntities.map((p) => p.normalizedValue));
  if (uniquePhones.size >= 2) {
    const first = phoneEntities[0];
    const second = phoneEntities.find(
      (p) => p.normalizedValue !== first.normalizedValue && p.sourceEvidenceId !== first.sourceEvidenceId
    );
    if (second) {
      addConflict(
        'phone_divergence',
        'Different phone numbers cited across evidence items',
        `${first.sourceEvidenceId} cites ${first.normalizedValue}, while ${second.sourceEvidenceId} cites ${second.normalizedValue}. Confirm whether both belong to the same incident or separate contacts.`,
        'medium',
        first.sourceEvidenceId,
        second.sourceEvidenceId
      );
    }
  }

  return contradictions;
}

/**
 * Builds structured side-by-side source comparisons for every contradiction finding
 * using only real persisted evidence excerpts (never invented text).
 */
export function buildContradictionComparisons(
  findings: InvestigationFinding[],
  evidence: EvidenceItem[],
  entities: ExtractedEntity[]
): ContradictionComparison[] {
  const evMap = new Map(evidence.map((e) => [e.evidenceId, e]));

  const buildSourceRef = (
    evidenceId: string,
    conflictType: ContradictionComparison['conflictType'],
    hintText: string
  ): ContradictionSourceRef | null => {
    if (!evidenceId) return null;
    const ev = evMap.get(evidenceId);
    if (!ev) {
      return {
        evidenceId,
        label: 'Evidence record not available',
        fileName: 'Not available',
        eventDate: 'Not available',
        excerpt: 'Referenced evidence ID is not present in current bundle.',
      };
    }

    let excerpt = '';
    if (conflictType === 'amount_mismatch') {
      const amtEnt = entities.find((e) => e.sourceEvidenceId === evidenceId && e.type === 'amount');
      excerpt = amtEnt?.contextSnippet || '';
    } else if (conflictType === 'phone_divergence') {
      const phoneEnt = entities.find((e) => e.sourceEvidenceId === evidenceId && e.type === 'phone');
      excerpt = phoneEnt?.contextSnippet || '';
    } else if (conflictType === 'duplicate_transaction') {
      const matchingHop = findings.find(
        (f) => f.kind === 'transaction_hop' && f.primaryEvidenceId === evidenceId && hintText.includes(f.referenceId)
      );
      if (matchingHop) {
        excerpt = `${matchingHop.eventDate || 'No timestamp'} · ${matchingHop.fromAccount} → ${matchingHop.toAccount} · INR ${matchingHop.amountInr.toLocaleString('en-IN')} · Ref ${matchingHop.referenceId}`;
      }
    } else if (conflictType === 'date_conflict') {
      const dateEnt = entities.find((e) => e.sourceEvidenceId === evidenceId && e.type === 'date');
      excerpt = dateEnt?.contextSnippet || '';
    }

    if (!excerpt) {
      excerpt = clampText(ev.extractedText.replace(/\s+/g, ' ').trim(), 220) || 'Not available';
    }

    return {
      evidenceId: ev.evidenceId,
      label: ev.label,
      fileName: ev.fileName,
      eventDate: normalizeDateString(ev.eventDate || '') || 'Date not available',
      excerpt,
    };
  };

  return findings
    .filter((f) => f.kind === 'contradiction')
    .map((f) => {
      const lowerTitle = f.title.toLowerCase();
      let conflictType: ContradictionComparison['conflictType'] = 'other';
      let resolutionHint = 'Compare both source documents side-by-side and record verification notes.';
      if (lowerTitle.includes('amount mismatch')) {
        conflictType = 'amount_mismatch';
        resolutionHint = 'Reconcile complainant narrative total against certified bank/UPI statement rows.';
      } else if (lowerTitle.includes('precedes') || lowerTitle.includes('conflicting event dates')) {
        conflictType = 'date_conflict';
        resolutionHint = 'Verify UTC/IST timezone, statement posting date, and original incident timestamp.';
      } else if (lowerTitle.includes('duplicate transaction')) {
        conflictType = 'duplicate_transaction';
        resolutionHint = 'Check original statement export for duplicated CSV rows or re-posted UTR debits.';
      } else if (lowerTitle.includes('phone numbers')) {
        conflictType = 'phone_divergence';
        resolutionHint = 'Confirm via lawful records whether both numbers belong to the same incident.';
      }

      return {
        findingId: f.findingId,
        conflictType,
        title: f.title,
        description: f.description,
        severity: f.severity,
        primarySource: buildSourceRef(f.primaryEvidenceId, conflictType, f.title),
        secondarySource: buildSourceRef(f.secondaryEvidenceId, conflictType, f.title),
        resolutionHint,
      };
    });
}

/**
 * Generates a unified deterministic chronological timeline from explicit timestamps only.
 * Missing timestamps are never fabricated from upload createdAt and stay anchored at the end.
 */
export function buildTimelineFromEntities(
  evidence: EvidenceItem[],
  entities: ExtractedEntity[],
  findings: InvestigationFinding[]
): TimelineEntry[] {
  const entries: TimelineEntry[] = [];

  evidence.forEach((ev) => {
    const stamp = parseChronologicalStamp(ev.eventDate || '');
    entries.push({
      id: `tl_ev_${ev.evidenceId}`,
      timestamp: stamp.isUndated ? 'Not available' : stamp.displayTime ? `${stamp.dateGroupKey} ${stamp.displayTime}` : stamp.dateGroupKey,
      sortKey: stamp.sortKey,
      kind: 'evidence',
      title: `Evidence logged: ${ev.label}`,
      detail: `${ev.fileName} · SHA-256 ${ev.sha256Hash.slice(0, 12)}…`,
      evidenceIds: [ev.evidenceId],
    });
  });

  findings
    .filter((f) => f.kind === 'transaction_hop')
    .forEach((hop) => {
      const stamp = parseChronologicalStamp(hop.eventDate || '');
      entries.push({
        id: `tl_hop_${hop.findingId}`,
        timestamp: stamp.isUndated ? 'Not available' : stamp.displayTime ? `${stamp.dateGroupKey} ${stamp.displayTime}` : stamp.dateGroupKey,
        sortKey: stamp.sortKey,
        kind: 'transaction',
        title: `Synthetic transfer ${hop.referenceId} · INR ${hop.amountInr.toLocaleString('en-IN')}`,
        detail: `${hop.fromAccount} -> ${hop.toAccount}`,
        evidenceIds: [hop.primaryEvidenceId].filter(Boolean),
        severity: hop.severity,
      });
    });

  entities
    .filter((e) => e.type === 'phone' || e.type === 'url' || e.type === 'email' || e.type === 'account')
    .slice(0, 24)
    .forEach((ent) => {
      const stamp = parseChronologicalStamp(ent.eventTimestamp || '');
      entries.push({
        id: `tl_ent_${ent.entityId}`,
        timestamp: stamp.isUndated ? 'Not available' : stamp.displayTime ? `${stamp.dateGroupKey} ${stamp.displayTime}` : stamp.dateGroupKey,
        sortKey: stamp.sortKey,
        kind: 'entity',
        title: `${ent.type.replace('_', ' ')} indicator: ${ent.normalizedValue}`,
        detail: ent.contextSnippet || `Extracted from ${ent.sourceEvidenceId}`,
        evidenceIds: [ent.sourceEvidenceId],
      });
    });

  findings
    .filter((f) => f.kind === 'contradiction')
    .forEach((con) => {
      entries.push({
        id: `tl_con_${con.findingId}`,
        timestamp: 'Review flag',
        sortKey: Number.MAX_SAFE_INTEGER,
        kind: 'contradiction',
        title: `Contradiction: ${con.title}`,
        detail: clampText(con.description, 160),
        evidenceIds: [con.primaryEvidenceId, con.secondaryEvidenceId].filter(Boolean),
        severity: con.severity,
      });
    });

  const kindOrder: Record<TimelineEntry['kind'], number> = {
    evidence: 0,
    transaction: 1,
    entity: 2,
    contradiction: 3,
  };

  return entries.sort((a, b) => {
    if (a.sortKey !== b.sortKey) return a.sortKey - b.sortKey;
    if (kindOrder[a.kind] !== kindOrder[b.kind]) return kindOrder[a.kind] - kindOrder[b.kind];
    const evCmp = (a.evidenceIds[0] ?? '').localeCompare(b.evidenceIds[0] ?? '');
    if (evCmp !== 0) return evCmp;
    return a.id.localeCompare(b.id);
  });
}

const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

function parseChronologicalStamp(rawDate: string): {
  dateGroupKey: string;
  displayDate: string;
  displayTime: string;
  sortKey: number;
  isUndated: boolean;
} {
  const trimmed = (rawDate || '').trim();
  if (!trimmed) {
    return {
      dateGroupKey: 'undated',
      displayDate: 'Date not available',
      displayTime: '',
      sortKey: Number.MAX_SAFE_INTEGER,
      isUndated: true,
    };
  }

  const normalized = normalizeDateString(trimmed);
  const match = normalized.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T\s](\d{1,2}):(\d{2}))?/);
  if (match) {
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const hour = match[4] !== undefined ? Number(match[4]) : 0;
    const minute = match[5] !== undefined ? Number(match[5]) : 0;
    if (isValidCalendarDate(year, month, day) && hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59) {
      const dateGroupKey = `${match[1]}-${match[2]}-${match[3]}`;
      const displayTime = match[4] !== undefined ? `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}` : '';
      return {
        dateGroupKey,
        displayDate: `${String(day).padStart(2, '0')} ${MONTH_NAMES[month - 1]} ${year}`,
        displayTime,
        sortKey: Date.UTC(year, month - 1, day, hour, minute),
        isUndated: false,
      };
    }
  }

  // Only allow ISO/RFC fallback if it looks like an explicit full timestamp (avoid ambiguous free-text parsing)
  if (/^\d{4}-\d{2}-\d{2}T/.test(trimmed)) {
    const fallbackParsed = Date.parse(trimmed);
    if (Number.isFinite(fallbackParsed)) {
      const d = new Date(fallbackParsed);
      const y = d.getUTCFullYear();
      const m = d.getUTCMonth();
      const day = d.getUTCDate();
      const hh = String(d.getUTCHours()).padStart(2, '0');
      const mm = String(d.getUTCMinutes()).padStart(2, '0');
      return {
        dateGroupKey: `${y}-${String(m + 1).padStart(2, '0')}-${String(day).padStart(2, '0')}`,
        displayDate: `${String(day).padStart(2, '0')} ${MONTH_NAMES[m]} ${y}`,
        displayTime: hh === '00' && mm === '00' ? '' : `${hh}:${mm}`,
        sortKey: fallbackParsed,
        isUndated: false,
      };
    }
  }

  return {
    dateGroupKey: 'undated',
    displayDate: 'Date not available',
    displayTime: '',
    sortKey: Number.MAX_SAFE_INTEGER,
    isUndated: true,
  };
}

/**
 * Pure deterministic builder for the interactive vertical chronological timeline.
 * Transforms evidence items and transaction hops into date-grouped, sorted, searchable structures.
 * Undated records always stay anchored at the end regardless of ascending/descending sort order.
 */
export function buildChronologicalTimelineGroups(params: {
  evidence: EvidenceItem[];
  findings: InvestigationFinding[];
  typeFilter?: ChronologicalFilterType;
  sortOrder?: ChronologicalSortOrder;
  searchQuery?: string;
}): ChronologicalTimelineResult {
  const {
    evidence,
    findings,
    typeFilter = 'all',
    sortOrder = 'asc',
    searchQuery = '',
  } = params;

  const hops = findings.filter((f) => f.kind === 'transaction_hop');
  const refCounts = new Map<string, number>();
  for (const h of hops) {
    const key = h.referenceId.trim().toUpperCase();
    if (key) refCounts.set(key, (refCounts.get(key) ?? 0) + 1);
  }

  const allEvents: ChronologicalEvent[] = [];

  for (const ev of evidence) {
    const stamp = parseChronologicalStamp(ev.eventDate || '');
    const snippetMax = 480;
    const isTruncated = ev.extractedText.length > snippetMax;
    const extractedTextSnippet = isTruncated
      ? `${ev.extractedText.slice(0, snippetMax)}…`
      : ev.extractedText;

    const searchBlob = [
      ev.evidenceId,
      ev.label,
      ev.fileName,
      ev.sourceType,
      ev.integrityStatus,
      ev.sha256Hash,
      stamp.dateGroupKey,
      stamp.displayDate,
      extractedTextSnippet,
    ]
      .join(' ')
      .toLowerCase();

    allEvents.push({
      id: `tl_ev_${ev.evidenceId}`,
      kind: 'evidence',
      dateGroupKey: stamp.dateGroupKey,
      displayDate: stamp.displayDate,
      displayTime: stamp.displayTime,
      sortKey: stamp.sortKey,
      title: ev.label,
      subtitle: `${ev.fileName} · ${ev.sizeBytes.toLocaleString('en-IN')} bytes`,
      sourceEvidenceId: ev.evidenceId,
      searchBlob,
      evidenceDetail: {
        evidenceId: ev.evidenceId,
        fileName: ev.fileName,
        mimeType: ev.mimeType,
        sizeBytes: ev.sizeBytes,
        sourceType: ev.sourceType,
        integrityStatus: ev.integrityStatus,
        sha256Hash: ev.sha256Hash,
        extractedTextSnippet,
        isTruncated,
      },
    });
  }

  for (const hop of hops) {
    const stamp = parseChronologicalStamp(hop.eventDate || '');
    const refUpper = hop.referenceId.trim().toUpperCase();
    const isDuplicateRef = refUpper.length > 0 && (refCounts.get(refUpper) ?? 0) > 1;
    const searchBlob = [
      hop.findingId,
      hop.referenceId,
      hop.fromAccount,
      hop.toAccount,
      hop.description,
      hop.primaryEvidenceId,
      String(hop.amountInr),
      stamp.dateGroupKey,
      stamp.displayDate,
      isDuplicateRef ? 'duplicate utr ref' : '',
    ]
      .join(' ')
      .toLowerCase();

    allEvents.push({
      id: `tl_tx_${hop.findingId}`,
      kind: 'transaction',
      dateGroupKey: stamp.dateGroupKey,
      displayDate: stamp.displayDate,
      displayTime: stamp.displayTime,
      sortKey: stamp.sortKey,
      title: `${hop.fromAccount} → ${hop.toAccount}`,
      subtitle: `Ref ${hop.referenceId || 'N/A'} · INR ${hop.amountInr.toLocaleString('en-IN')}`,
      sourceEvidenceId: hop.primaryEvidenceId,
      searchBlob,
      transactionDetail: {
        findingId: hop.findingId,
        referenceId: hop.referenceId,
        fromAccount: hop.fromAccount,
        toAccount: hop.toAccount,
        amountInr: hop.amountInr,
        severity: hop.severity,
        description: hop.description,
        isDuplicateRef,
      },
    });
  }

  const q = searchQuery.trim().toLowerCase();
  const filtered = allEvents.filter((evt) => {
    if (typeFilter !== 'all' && evt.kind !== typeFilter) return false;
    if (q && !evt.searchBlob.includes(q)) return false;
    return true;
  });

  const dir = sortOrder === 'asc' ? 1 : -1;
  filtered.sort((a, b) => {
    const aUndated = a.dateGroupKey === 'undated';
    const bUndated = b.dateGroupKey === 'undated';
    if (aUndated && !bUndated) return 1;
    if (!aUndated && bUndated) return -1;
    if (a.sortKey !== b.sortKey) return (a.sortKey - b.sortKey) * dir;
    if (a.kind !== b.kind) {
      return (a.kind === 'evidence' ? -1 : 1) * dir;
    }
    return a.id.localeCompare(b.id) * dir;
  });

  const groupMap = new Map<string, ChronologicalDateGroup>();
  for (const evt of filtered) {
    let group = groupMap.get(evt.dateGroupKey);
    if (!group) {
      group = {
        dateKey: evt.dateGroupKey,
        displayDate: evt.displayDate,
        isUndated: evt.dateGroupKey === 'undated',
        events: [],
        totalAmountInr: 0,
      };
      groupMap.set(evt.dateGroupKey, group);
    }
    group.events.push(evt);
    if (evt.transactionDetail) {
      group.totalAmountInr = Math.round((group.totalAmountInr + evt.transactionDetail.amountInr) * 100) / 100;
    }
  }

  const groups = Array.from(groupMap.values());
  const datedGroups = groups.filter((g) => !g.isUndated);
  let dateSpanLabel = 'No dated events';
  if (datedGroups.length === 1) {
    dateSpanLabel = datedGroups[0].displayDate;
  } else if (datedGroups.length > 1) {
    const orderedKeys = [...datedGroups].sort((a, b) => a.dateKey.localeCompare(b.dateKey));
    dateSpanLabel = `${orderedKeys[0].displayDate} – ${orderedKeys[orderedKeys.length - 1].displayDate}`;
  }

  const totalAmountInr =
    Math.round(
      filtered.reduce((sum, evt) => sum + (evt.transactionDetail?.amountInr ?? 0), 0) * 100
    ) / 100;

  return {
    groups,
    visibleCount: filtered.length,
    totalEvidenceCount: evidence.length,
    totalTransactionCount: hops.length,
    totalAmountInr,
    dateSpanLabel,
  };
}

/**
 * Generates Cytoscape.js graph elements from the exact same normalized entities
 * and transaction hops used by the timeline.
 */
export function buildGraphFromEntities(
  caseRecord: InvestigationCase,
  evidence: EvidenceItem[],
  entities: ExtractedEntity[],
  findings: InvestigationFinding[]
): { nodes: GraphNodeData[]; edges: GraphEdgeData[] } {
  const nodes: GraphNodeData[] = [];
  const edges: GraphEdgeData[] = [];
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();

  const addNode = (node: GraphNodeData) => {
    if (nodeIds.has(node.id)) return;
    nodeIds.add(node.id);
    nodes.push(node);
  };

  const addEdge = (edge: GraphEdgeData) => {
    if (edgeIds.has(edge.id) || edge.source === edge.target) return;
    edgeIds.add(edge.id);
    edges.push(edge);
  };

  const caseNodeId = `case_${caseRecord.caseId}`;
  addNode({
    id: caseNodeId,
    label: caseRecord.caseNumber,
    type: 'case',
    detail: `${caseRecord.title} (${caseRecord.category.replace('_', ' ')})`,
  });

  const flaggedEvidenceIds = new Set<string>();
  findings
    .filter((f) => f.kind === 'contradiction')
    .forEach((f) => {
      if (f.primaryEvidenceId) flaggedEvidenceIds.add(f.primaryEvidenceId);
      if (f.secondaryEvidenceId) flaggedEvidenceIds.add(f.secondaryEvidenceId);
    });

  const isKnownAccount = (acct: string): boolean => {
    const t = (acct || '').trim().toLowerCase();
    return t.length > 0 && t !== 'unknown source' && t !== 'unknown destination' && t !== 'n/a';
  };

  for (const ev of evidence) {
    const evNodeId = `ev_${ev.evidenceId}`;
    addNode({
      id: evNodeId,
      label: clampText(ev.label, 28),
      type: 'evidence',
      sourceEvidenceId: ev.evidenceId,
      detail: `${ev.fileName} | SHA-256: ${ev.sha256Hash.slice(0, 16)}...`,
      flagged: flaggedEvidenceIds.has(ev.evidenceId),
    });
    addEdge({
      id: `e_${caseNodeId}_${evNodeId}`,
      source: caseNodeId,
      target: evNodeId,
      label: 'evidence',
      kind: 'contains',
      evidenceId: ev.evidenceId,
      relationBasis: `Case ${caseRecord.caseNumber} contains vaulted item ${ev.evidenceId}`,
    });
  }

  // Deduplicate shared normalized indicators across multiple evidence items to reveal documented correlation
  const sharedNodeMap = new Map<string, string>();
  const relevantEntities = entities.filter((e) => e.type !== 'date' && e.type !== 'amount');
  for (const ent of relevantEntities) {
    const evNodeId = `ev_${ent.sourceEvidenceId}`;
    // Only attach indicator nodes and edges when the source evidence node actually exists
    if (!nodeIds.has(evNodeId)) continue;
    const key = `${ent.type}::${ent.normalizedValue.toLowerCase()}`;
    let entNodeId = sharedNodeMap.get(key);
    if (!entNodeId) {
      entNodeId = sanitizeId(`node_${ent.type}_${ent.normalizedValue.slice(0, 20)}_${ent.entityId.slice(-6)}`, 'node');
      sharedNodeMap.set(key, entNodeId);
      addNode({
        id: entNodeId,
        label: clampText(ent.normalizedValue, 26),
        type: ent.type,
        sourceEvidenceId: ent.sourceEvidenceId,
        detail: `${ent.type}: ${ent.normalizedValue} (${ent.status}) · raw: "${ent.rawValue}"`,
        flagged: ent.status === 'flagged',
      });
    }
    addEdge({
      id: `e_${entNodeId}_${evNodeId}`,
      source: evNodeId,
      target: entNodeId,
      label: ent.type,
      kind: 'extracted_from',
      evidenceId: ent.sourceEvidenceId,
      relationBasis: `Extracted from ${ent.sourceEvidenceId} ("${clampText(ent.rawValue, 60)}")`,
    });
  }

  // Reconstructed transaction flow edges ONLY when documented by an existing evidence item & real accounts
  const ensureAccountNode = (accountName: string, primaryEvidenceId: string): string => {
    const key = `account::${accountName.toLowerCase()}`;
    const existing = sharedNodeMap.get(key);
    if (existing) return existing;
    const acctId = sanitizeId(`acct_${accountName}`, 'acct');
    sharedNodeMap.set(key, acctId);
    addNode({
      id: acctId,
      label: clampText(accountName, 24),
      type: 'account',
      sourceEvidenceId: primaryEvidenceId,
      detail: `Synthetic account / handle: ${accountName}`,
    });
    return acctId;
  };

  for (const hop of findings.filter((f) => f.kind === 'transaction_hop')) {
    const evNodeId = `ev_${hop.primaryEvidenceId}`;
    if (!hop.primaryEvidenceId || !nodeIds.has(evNodeId)) continue;
    if (!isKnownAccount(hop.fromAccount) || !isKnownAccount(hop.toAccount)) continue;
    const fromId = ensureAccountNode(hop.fromAccount, hop.primaryEvidenceId);
    const toId = ensureAccountNode(hop.toAccount, hop.primaryEvidenceId);
    addEdge({
      id: `tx_${hop.findingId}`,
      source: fromId,
      target: toId,
      label: `INR ${hop.amountInr.toLocaleString('en-IN')}`,
      kind: 'transfer',
      amountInr: hop.amountInr,
      evidenceId: hop.primaryEvidenceId,
      relationBasis: `Ref ${hop.referenceId || 'N/A'} documented in ${hop.primaryEvidenceId}`,
    });
    addEdge({
      id: `e_ev_${evNodeId}_${fromId}`,
      source: evNodeId,
      target: fromId,
      label: 'ledger',
      kind: 'correlates',
      evidenceId: hop.primaryEvidenceId,
      relationBasis: `Account referenced in ${hop.primaryEvidenceId} (${hop.referenceId || 'transfer row'})`,
    });
  }

  return { nodes, edges };
}

/**
 * Validates AI-generated claims against the real evidence ID allowlist.
 * Strips hallucinated IDs and downgrades ANY verified fact with zero valid citations
 * into unresolvedQuestions so unsupported AI claims never appear under Verified Facts.
 */
export function validateAndGroundAiClaims(
  aiData: AiAnalysisResponse,
  allowedEvidenceIds: Set<string>
): {
  grounded: AiAnalysisResponse;
  removedCitationIds: string[];
  downgradedClaims: Array<{ statement: string; invalidIds: string[] }>;
} {
  const removedCitationIds: string[] = [];
  const downgradedClaims: Array<{ statement: string; invalidIds: string[] }> = [];

  const filterCitations = (ids: string[]) => {
    const valid: string[] = [];
    const invalid: string[] = [];
    const seen = new Set<string>();
    for (const rawId of ids) {
      const id = rawId.trim();
      if (!id || seen.has(id)) continue;
      seen.add(id);
      if (allowedEvidenceIds.has(id)) {
        valid.push(id);
      } else {
        invalid.push(id);
        removedCitationIds.push(id);
      }
    }
    return { valid, invalid };
  };

  const keptFacts: AiAnalysisResponse['verifiedFacts'] = [];
  const extraUnresolved: string[] = [];

  for (const claim of aiData.verifiedFacts) {
    const { valid, invalid } = filterCitations(claim.evidenceIds);
    if (valid.length === 0) {
      downgradedClaims.push({ statement: claim.statement, invalidIds: invalid });
      extraUnresolved.push(
        clampText(
          `[Unsupported AI claim removed from Facts — no valid evidence citation] ${claim.statement}`,
          395
        )
      );
      continue;
    }
    keptFacts.push({
      ...claim,
      evidenceIds: valid,
    });
  }

  const sanitizedHypotheses = aiData.aiHypotheses.map((h) => {
    const { valid } = filterCitations(h.evidenceIds);
    return {
      ...h,
      evidenceIds: valid,
      // Hypotheses are always at least medium uncertainty
      uncertainty: h.uncertainty === 'low' ? 'medium' : h.uncertainty,
    };
  });

  const combinedQuestions = [
    ...aiData.unresolvedQuestions,
    ...extraUnresolved,
  ].slice(0, 15);

  const normalizedMissing = (aiData.suggestedMissingEvidence || []).map((m) => ({
    ...m,
    title: /^recommendation:/i.test(m.title.trim()) ? m.title.trim() : clampText(`Recommendation: ${m.title.trim()}`, 195),
  }));

  let uncertaintyNote = aiData.uncertaintyNote || '';
  if (downgradedClaims.length > 0) {
    const suffix = ` ${downgradedClaims.length} unsupported factual claim(s) lacked valid evidence IDs and were moved to Unresolved Questions.`;
    uncertaintyNote = clampText(`${uncertaintyNote}${suffix}`.trim(), 980);
  }

  return {
    grounded: {
      ...aiData,
      verifiedFacts: keptFacts,
      aiHypotheses: sanitizedHypotheses,
      unresolvedQuestions: combinedQuestions,
      suggestedMissingEvidence: normalizedMissing,
      uncertaintyNote,
    },
    removedCitationIds: Array.from(new Set(removedCitationIds)),
    downgradedClaims,
  };
}

/**
 * Audits every non-empty factual line in a saved report's verifiedFactsText
 * to verify it cites at least one existing evidenceId from the case bundle.
 */
export function auditReportClaimCitations(
  report: Pick<CaseReport, 'verifiedFactsText'>,
  evidence: EvidenceItem[]
): ReportCitationAudit {
  const validIds = new Set(evidence.map((e) => e.evidenceId));
  const rawLines = (report.verifiedFactsText || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !/^not available/i.test(l));

  const items: ReportClaimAuditItem[] = [];
  const invalidSet = new Set<string>();

  for (const line of rawLines) {
    const matches = Array.from(line.matchAll(/\[EV:([^\]]+)\]/g));
    const citedIds = matches
      .flatMap((m) => m[1].split(',').map((s) => s.trim()))
      .filter((id) => id.length > 0 && id.toLowerCase() !== 'not available' && id.toLowerCase() !== 'none');

    const validCited = citedIds.filter((id) => validIds.has(id));
    const invalidCited = citedIds.filter((id) => !validIds.has(id));
    invalidCited.forEach((id) => invalidSet.add(id));

    items.push({
      line,
      citedEvidenceIds: validCited,
      invalidEvidenceIds: invalidCited,
      isGrounded: validCited.length > 0 && invalidCited.length === 0,
    });
  }

  const groundedClaims = items.filter((i) => i.isGrounded).length;
  return {
    totalClaims: items.length,
    groundedClaims,
    ungroundedClaims: items.length - groundedClaims,
    invalidCitationIds: Array.from(invalidSet),
    items,
  };
}

export function buildDeterministicReport(params: {
  caseRecord: InvestigationCase;
  evidence: EvidenceItem[];
  entities: ExtractedEntity[];
  findings: InvestigationFinding[];
  nowIso?: string;
}): CaseReport {
  const { caseRecord, evidence, entities, findings, nowIso = new Date().toISOString() } = params;
  const evIds = new Set(evidence.map((e) => e.evidenceId));
  const txSummary = reconstructTransactionFlows(entities, findings);
  const missing = findings.filter((f) => f.kind === 'missing_evidence');
  const contradictions = findings.filter((f) => f.kind === 'contradiction');

  const factLines = evidence.map(
    (ev, idx) =>
      `${idx + 1}. [EV:${ev.evidenceId}] Logged "${ev.label}" (${ev.fileName}, ${ev.sizeBytes} bytes, SHA-256 ${ev.sha256Hash.slice(0, 16)}…). Event date: ${normalizeDateString(ev.eventDate || '') || 'Not available'}.`
  );
  const ungroundedHops: InvestigationFinding[] = [];
  for (const h of txSummary.hops) {
    if (h.primaryEvidenceId && evIds.has(h.primaryEvidenceId)) {
      factLines.push(
        `• [EV:${h.primaryEvidenceId}] Recorded transfer ${h.referenceId}: ${h.fromAccount} -> ${h.toAccount} for INR ${h.amountInr.toLocaleString('en-IN')} (${normalizeDateString(h.eventDate || '') || 'date not available'}).`
      );
    } else {
      ungroundedHops.push(h);
    }
  }

  const hypothesisLines = [
    contradictions.length > 0
      ? `1. Potential reporting or sequencing variance identified (${contradictions.length} flag(s)). Hypothesis (unverified): secondary transaction channel or timestamp lag may explain the discrepancy; requires lawful bank confirmation.`
      : '1. No automated contradictions were flagged across current synthetic documents. Hypothesis (unverified): indicator correlation should be re-checked after telecom and bank responses arrive.',
    txSummary.hops.length >= 2
      ? '2. Multi-hop transfer sequence suggests possible layering across synthetic accounts. Do not treat account holders as suspects without verified KYC and lawful attribution.'
      : '2. Transfer chain is currently incomplete or not available; no layering pattern can be asserted from existing records.',
  ];

  const questionLines: string[] = [];
  if (missing.length > 0) {
    missing.forEach((m, idx) => {
      const label = /^recommendation:/i.test(m.title.trim()) ? m.title.trim() : `Recommendation: ${m.title}`;
      questionLines.push(`${idx + 1}. ${label} — ${m.description}`);
    });
  } else {
    questionLines.push('1. Recommendation: Confirm independent verification of all external telecom, banking, and ISP preservation logs.');
  }
  ungroundedHops.forEach((h) => {
    questionLines.push(
      `• Unverified transfer entry excluded from Facts (missing valid source Evidence ID): ${h.referenceId} (${h.fromAccount} -> ${h.toAccount}, INR ${h.amountInr.toLocaleString('en-IN')}).`
    );
  });

  const groundedHopCount = txSummary.hops.length - ungroundedHops.length;
  const summaryEn =
    `Case ${caseRecord.caseNumber} (${caseRecord.title}) contains ${evidence.length} vaulted evidence item(s), ` +
    `${entities.length} normalized indicator(s), ${txSummary.hops.length} reconstructed synthetic transfer hop(s) ` +
    `totaling INR ${txSummary.totalTransferredInr.toLocaleString('en-IN')}, ${missing.length} missing-evidence recommendation(s), and ` +
    `${contradictions.length} contradiction flag(s). All findings represent preliminary synthetic review notes; no guilt is inferred.`;

  const summaryTa =
    `வழக்கு ${caseRecord.caseNumber} (${caseRecord.title}): ${evidence.length} ஆவணச் சான்றுகள், ` +
    `${entities.length} ஒத்திசைக்கப்பட்ட குறியீடுகள், INR ${txSummary.totalTransferredInr.toLocaleString('en-IN')} மதிப்புள்ள ` +
    `${txSummary.hops.length} மாதிரி பணப் பரிமாற்றப் படிகள், ${missing.length} விடுபட்ட சான்றுப் பரிந்துரைகள் மற்றும் ` +
    `${contradictions.length} முரண்பாடு எச்சரிக்கைகள் பதிவு செய்யப்பட்டுள்ளன. இவை ஆரம்பநிலை ஆய்வுக் குறிப்புகள் மட்டுமே; எவர் மீதும் குற்றம் உறுதி செய்யப்படவில்லை.`;

  const deterministicSlug = nowIso.replace(/[^0-9]/g, '').slice(0, 17) || 'deterministic';

  return {
    reportId: sanitizeId(`rep_${caseRecord.caseId}_${deterministicSlug}`, 'rep'),
    caseId: caseRecord.caseId,
    ownerId: caseRecord.ownerId,
    title: `Preliminary Evidence Review — ${caseRecord.caseNumber}`,
    summaryEn: clampText(summaryEn, 3900),
    summaryTa: clampText(summaryTa, 3900),
    verifiedFactsText: clampText(factLines.join('\n') || 'Not available — no vaulted evidence attached.', 5900),
    aiHypothesesText: clampText(hypothesisLines.join('\n'), 3900),
    unresolvedQuestionsText: clampText(questionLines.join('\n'), 3900),
    citationsCount: evidence.length + groundedHopCount,
    uncertaintyNote:
      'Generated deterministically from normalized synthetic records without external model inference. Every factual claim cites a valid Evidence ID; hypotheses remain unverified.',
    generatedBy: 'deterministic_template',
    createdAt: nowIso,
  };
}

export function buildCaseCsvExport(bundle: {
  caseRecord: InvestigationCase;
  evidence: EvidenceItem[];
  entities: ExtractedEntity[];
  findings: InvestigationFinding[];
}): string {
  const esc = (val: string | number | boolean) => {
    const str = String(val);
    const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
    return `"${safe.replace(/"/g, '""')}"`;
  };
  const lines = [
    ['RecordType', 'ID', 'LabelOrType', 'NormalizedValueOrTitle', 'SourceEvidenceID', 'AmountINR', 'Date', 'HashOrDetail']
      .map(esc)
      .join(','),
  ];

  for (const ev of bundle.evidence) {
    lines.push(
      ['EVIDENCE', ev.evidenceId, ev.sourceType, ev.label, ev.evidenceId, '', ev.eventDate, ev.sha256Hash]
        .map(esc)
        .join(',')
    );
  }
  for (const ent of bundle.entities) {
    lines.push(
      [
        'ENTITY',
        ent.entityId,
        ent.type,
        ent.normalizedValue,
        ent.sourceEvidenceId,
        ent.amountInr || '',
        ent.eventTimestamp,
        ent.contextSnippet,
      ]
        .map(esc)
        .join(',')
    );
  }
  for (const f of bundle.findings) {
    lines.push(
      [
        f.kind.toUpperCase(),
        f.findingId,
        f.severity,
        f.title,
        f.primaryEvidenceId,
        f.amountInr || '',
        f.eventDate,
        f.description,
      ]
        .map(esc)
        .join(',')
    );
  }
  return lines.join('\n');
}
