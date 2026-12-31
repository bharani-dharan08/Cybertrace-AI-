import { auditReportClaimCitations, computeSha256Hex, reconstructTransactionFlows } from './forensics';
import type { FullCaseBundle } from './types';

export interface PrintReportOptions {
  watermarkText?: string;
  investigatorName?: string;
  investigatorBadge?: string;
  unitName?: string;
  analystName?: string;
  reviewerName?: string;
  generatedAtIso?: string;
  includePrintToolbar?: boolean;
}

export function escapeHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function formatFingerprintBlocks(hex64: string): string {
  const clean = hex64.toUpperCase().replace(/[^A-F0-9]/g, '');
  const blocks: string[] = [];
  for (let i = 0; i < clean.length; i += 8) {
    blocks.push(clean.slice(i, i + 8));
  }
  return blocks.join(' ');
}

export function buildCustodyManifestCanonical(bundle: FullCaseBundle): string {
  const latestReport = bundle.reports[0];
  const sortedEvidence = [...bundle.evidence]
    .sort((a, b) => a.evidenceId.localeCompare(b.evidenceId))
    .map((ev) => `${ev.evidenceId}:${ev.sha256Hash}`)
    .join('|');
  const reportPart = latestReport
    ? `${latestReport.reportId}:${latestReport.generatedBy}:${latestReport.citationsCount}`
    : 'NO_REPORT';
  return [
    'CYBERTRACE_CUSTODY_MANIFEST_V1',
    bundle.caseRecord.caseNumber,
    bundle.caseRecord.caseId,
    reportPart,
    `COUNT=${bundle.evidence.length}`,
    sortedEvidence,
  ].join('|');
}

export async function computeCustodyManifestHash(bundle: FullCaseBundle): Promise<string> {
  return computeSha256Hex(buildCustodyManifestCanonical(bundle));
}

function buildSvgWatermarkDataUri(label: string): string {
  const safeLabel = escapeHtml(label.slice(0, 60));
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="520" height="320" viewBox="0 0 520 320">
    <g transform="translate(260,160) rotate(-32)">
      <text x="0" y="0" text-anchor="middle" dominant-baseline="middle"
        font-family="system-ui,-apple-system,Segoe UI,Arial,sans-serif"
        font-size="22" font-weight="700" letter-spacing="3"
        fill="#334155" fill-opacity="0.095">${safeLabel}</text>
      <text x="0" y="28" text-anchor="middle" dominant-baseline="middle"
        font-family="monospace" font-size="10" letter-spacing="2"
        fill="#475569" fill-opacity="0.08">CYBERTRACE AI · INTEGRITY CONTROLLED COPY</text>
    </g>
  </svg>`;
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

export function buildPrintableCaseReportHtml(
  bundle: FullCaseBundle,
  manifestHash: string,
  options: PrintReportOptions = {}
): string {
  const {
    investigatorName = '',
    investigatorBadge = '',
    unitName = bundle.caseRecord.isDemo ? 'Cyber Crime Wing (Synthetic Sandbox)' : '',
    analystName = '',
    reviewerName = '',
    generatedAtIso = new Date().toISOString(),
    includePrintToolbar = true,
  } = options;

  const defaultWatermark = bundle.caseRecord.isDemo
    ? 'SYNTHETIC DEMO · NOT OFFICIAL RECORD'
    : 'CONFIDENTIAL · WORKING COPY';
  const watermarkText = (options.watermarkText?.trim() || defaultWatermark).toUpperCase().slice(0, 60);
  const watermarkUri = buildSvgWatermarkDataUri(watermarkText);

  const latestReport = bundle.reports[0];
  const citationAudit = latestReport ? auditReportClaimCitations(latestReport, bundle.evidence) : null;
  const txSummary = reconstructTransactionFlows(bundle.entities, bundle.findings);
  const fingerprint = formatFingerprintBlocks(manifestHash);
  const shortSig = manifestHash.slice(0, 16).toUpperCase();
  const verificationCount = bundle.evidence.filter((e) => e.integrityStatus === 'verified').length;
  const mismatchCount = bundle.evidence.filter((e) => e.integrityStatus === 'mismatch').length;
  const contradictionCount = bundle.findings.filter((f) => f.kind === 'contradiction').length;
  const missingCount = bundle.findings.filter((f) => f.kind === 'missing_evidence').length;

  const evRows = bundle.evidence.length
    ? bundle.evidence
        .map(
          (ev) => `<tr>
            <td class="mono nowrap">${escapeHtml(ev.evidenceId)}</td>
            <td><strong>${escapeHtml(ev.label)}</strong><div class="sub">${escapeHtml(ev.fileName)} · ${Math.max(0, Math.round(ev.sizeBytes)).toLocaleString('en-IN')} bytes</div></td>
            <td class="nowrap">${escapeHtml(ev.eventDate || 'Not available')}</td>
            <td class="nowrap"><span class="status-tag status-${escapeHtml(ev.integrityStatus)}">${escapeHtml(ev.integrityStatus.toUpperCase())}</span></td>
            <td class="mono hash-cell">${escapeHtml(ev.sha256Hash)}</td>
          </tr>`
        )
        .join('')
    : `<tr><td colspan="5" class="muted">No evidence items vaulted yet.</td></tr>`;

  const auditRows = bundle.auditEvents.slice(0, 10).length
    ? bundle.auditEvents
        .slice(0, 10)
        .map(
          (evt) => `<tr>
            <td class="mono nowrap audit-cell">${escapeHtml(evt.createdAt.replace('T', ' ').slice(0, 19))}Z</td>
            <td class="mono audit-cell audit-token">${escapeHtml(evt.action)}</td>
            <td class="mono audit-cell audit-token">${escapeHtml(evt.actorId)}</td>
            <td class="mono audit-cell audit-token">${escapeHtml(evt.targetId)}</td>
            <td class="audit-detail">${escapeHtml(evt.details)}</td>
          </tr>`
        )
        .join('')
    : `<tr><td colspan="5" class="muted">No audit events recorded.</td></tr>`;

  const categoryLabels: Record<string, string> = {
    upi_phishing: 'UPI Phishing',
    job_scam: 'Job / Task Scam',
    account_takeover: 'Account Takeover',
    investment_fraud: 'Investment Fraud',
    sim_swap: 'SIM Swap',
    other: 'Other',
  };

  const prefilledValue = (val: string) =>
    val.trim()
      ? `<div class="field-val">${escapeHtml(val.trim())}</div>`
      : `<div class="field-line" aria-label="blank line"></div>`;

  const toolbarHtml = includePrintToolbar
    ? `<div class="print-toolbar no-print">
        <div class="toolbar-meta">
          <strong>Print-Ready Report:</strong> ${escapeHtml(bundle.caseRecord.caseNumber)} · Watermark: ${escapeHtml(watermarkText)}
        </div>
        <button type="button" class="print-btn" onclick="window.print()">Print / Save as PDF</button>
      </div>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(bundle.caseRecord.caseNumber)} — CYBERTRACE AI Official Print Report</title>
  <style>
    @page {
      size: A4 portrait;
      margin: 16mm 14mm 18mm 14mm;
      @top-left {
        content: "CYBERTRACE AI · ${escapeHtml(bundle.caseRecord.caseNumber)}";
        font-family: monospace;
        font-size: 7.5pt;
        color: #64748b;
      }
      @top-right {
        content: "${escapeHtml(watermarkText)}";
        font-family: system-ui, sans-serif;
        font-size: 7pt;
        font-weight: 700;
        color: #92400e;
        letter-spacing: 0.06em;
      }
      @bottom-left {
        content: "Manifest SHA-256: ${escapeHtml(shortSig)}… · Synthetic Training / Working Copy";
        font-family: monospace;
        font-size: 7pt;
        color: #64748b;
      }
      @bottom-right {
        content: "Page " counter(page) " of " counter(pages);
        font-family: monospace;
        font-size: 7pt;
        color: #64748b;
      }
    }

    * {
      box-sizing: border-box;
      -webkit-print-color-adjust: exact !important;
      print-color-adjust: exact !important;
    }

    html, body {
      margin: 0;
      padding: 0;
      background: #e2e8f0;
      color: #0f172a;
      font-family: system-ui, -apple-system, "Segoe UI", "Noto Sans Tamil", Roboto, sans-serif;
      font-size: 10.5pt;
      line-height: 1.5;
    }

    .print-toolbar {
      position: sticky;
      top: 0;
      z-index: 50;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 10px 20px;
      background: #0b1220;
      color: #e2e8f0;
      border-bottom: 1px solid #1e293b;
      font-size: 12px;
    }
    .toolbar-meta { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .print-btn {
      background: #06b6d4;
      color: #020617;
      border: none;
      border-radius: 6px;
      padding: 7px 14px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      white-space: nowrap;
    }
    .print-btn:hover { background: #22d3ee; }

    .sheet {
      position: relative;
      max-width: 210mm;
      margin: 18px auto;
      background: #ffffff;
      padding: 16mm 14mm;
      box-shadow: 0 12px 32px rgba(15, 23, 42, 0.16);
      overflow: hidden;
    }

    /* Repeating diagonal watermark layer across entire printed dossier */
    .watermark-layer {
      position: fixed;
      inset: 0;
      z-index: 10;
      pointer-events: none;
      mix-blend-mode: multiply;
      background-image: url("${watermarkUri}");
      background-repeat: repeat;
      background-size: 380px 235px;
    }
    .sheet-watermark {
      position: absolute;
      inset: 0;
      z-index: 10;
      pointer-events: none;
      mix-blend-mode: multiply;
      background-image: url("${watermarkUri}");
      background-repeat: repeat;
      background-size: 380px 235px;
    }

    .content {
      position: relative;
      z-index: 1;
    }

    .classification-strip {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      border: 1.5px solid ${bundle.caseRecord.isDemo ? '#b45309' : '#0f172a'};
      background: ${bundle.caseRecord.isDemo ? '#fffbeb' : '#f1f5f9'};
      color: ${bundle.caseRecord.isDemo ? '#92400e' : '#0f172a'};
      padding: 6px 10px;
      font-size: 8.5pt;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      margin-bottom: 14px;
    }

    .doc-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 12px;
      margin-bottom: 16px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .crest {
      width: 40px;
      height: 40px;
      border: 2px solid #0f172a;
      border-radius: 6px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: monospace;
      font-weight: 800;
      font-size: 13pt;
      background: #0f172a;
      color: #22d3ee;
      flex-shrink: 0;
    }
    .brand-title { font-size: 11pt; font-weight: 800; letter-spacing: 0.08em; margin: 0; }
    .brand-sub { font-size: 8pt; color: #475569; margin: 1px 0 0 0; }
    .case-title { font-size: 15.5pt; font-weight: 800; margin: 8px 0 2px 0; color: #0f172a; line-height: 1.25; }
    .doc-id-box {
      text-align: right;
      font-family: monospace;
      font-size: 8.5pt;
      color: #334155;
      border: 1px solid #cbd5e1;
      background: #f8fafc;
      padding: 6px 10px;
      border-radius: 4px;
      white-space: nowrap;
    }

    .meta-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 8px;
      margin-bottom: 16px;
    }
    .meta-cell {
      border: 1px solid #cbd5e1;
      border-radius: 4px;
      padding: 6px 8px;
      background: rgba(248, 250, 252, 0.9);
    }
    .meta-label { font-size: 7pt; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; font-weight: 700; }
    .meta-val { font-size: 9.5pt; font-weight: 700; color: #0f172a; margin-top: 2px; word-break: break-word; }

    h2 {
      font-size: 10.5pt;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #0f172a;
      border-bottom: 1.5px solid #cbd5e1;
      padding-bottom: 3px;
      margin: 16px 0 8px 0;
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
    }
    h2 span.sec-tag {
      font-size: 7.5pt;
      font-weight: 600;
      color: #475569;
      text-transform: none;
      letter-spacing: 0;
    }

    .box {
      background: rgba(248, 250, 252, 0.88);
      border: 1px solid #cbd5e1;
      border-radius: 4px;
      padding: 9px 11px;
      white-space: pre-wrap;
      font-size: 9pt;
      line-height: 1.5;
      word-break: break-word;
    }
    .box-hyp {
      background: rgba(245, 243, 255, 0.88);
      border-color: #c4b5fd;
    }
    .box-open {
      background: rgba(255, 251, 235, 0.88);
      border-color: #fcd34d;
    }

    .two-col {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 8pt;
      margin-top: 4px;
      background: rgba(255, 255, 255, 0.92);
    }
    th, td {
      border: 1px solid #cbd5e1;
      padding: 5px 6px;
      text-align: left;
      vertical-align: top;
      word-break: break-word;
    }
    th {
      background: #f1f5f9;
      font-size: 7.5pt;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #334155;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .nowrap { white-space: nowrap; }
    .sub { font-size: 7pt; color: #64748b; margin-top: 2px; }
    .hash-cell { font-size: 6.7pt; line-height: 1.35; word-break: break-all; }
    .audit-table { table-layout: fixed; }
    .audit-cell { font-size: 6.9pt; line-height: 1.35; }
    .audit-token { word-break: normal; overflow-wrap: break-word; }
    .audit-detail { font-size: 7.5pt; line-height: 1.35; word-break: normal; overflow-wrap: break-word; }
    .muted { color: #64748b; font-style: italic; text-align: center; padding: 10px; }

    .status-tag {
      display: inline-block;
      font-size: 6.8pt;
      font-weight: 700;
      padding: 1px 5px;
      border-radius: 3px;
      border: 1px solid #94a3b8;
    }
    .status-verified { background: #ecfdf5; color: #065f46; border-color: #6ee7b7; }
    .status-pending { background: #fffbeb; color: #92400e; border-color: #fcd34d; }
    .status-mismatch { background: #fef2f2; color: #991b1b; border-color: #fca5a5; }

    /* Cryptographic Chain-of-Custody Signature Block */
    .custody-block {
      margin-top: 16px;
      border: 2px solid #0f172a;
      border-radius: 6px;
      padding: 12px 14px;
      background: rgba(248, 250, 252, 0.96);
      page-break-inside: avoid;
      break-inside: avoid;
    }
    .custody-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      border-bottom: 1px solid #cbd5e1;
      padding-bottom: 8px;
      margin-bottom: 10px;
    }
    .custody-title {
      font-size: 10pt;
      font-weight: 800;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: #0f172a;
    }
    .seal-badge {
      border: 1.5px solid #0f172a;
      border-radius: 4px;
      padding: 3px 8px;
      font-family: monospace;
      font-size: 7.5pt;
      font-weight: 700;
      background: #0f172a;
      color: #67e8f9;
      white-space: nowrap;
    }
    .digest-banner {
      background: #0f172a;
      color: #f8fafc;
      border-radius: 4px;
      padding: 8px 10px;
      margin-bottom: 10px;
    }
    .digest-label {
      font-size: 7pt;
      color: #67e8f9;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      font-weight: 700;
    }
    .digest-hex {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 8.6pt;
      font-weight: 700;
      letter-spacing: 0.04em;
      margin-top: 3px;
      line-height: 1.45;
      word-break: break-word;
    }
    .digest-formula {
      font-family: monospace;
      font-size: 6.7pt;
      color: #94a3b8;
      margin-top: 4px;
    }
    .custody-stats {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 6px;
      margin-bottom: 8px;
      font-size: 7.8pt;
    }
    .custody-stat {
      border: 1px solid #cbd5e1;
      background: #ffffff;
      border-radius: 3px;
      padding: 4px 7px;
    }
    .custody-note {
      font-size: 7.2pt;
      color: #475569;
      margin-top: 8px;
      line-height: 1.4;
    }

    /* Investigator Sign-Off Fields */
    .signoff-section {
      margin-top: 16px;
      page-break-inside: avoid;
      break-inside: avoid;
    }
    .signoff-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-top: 6px;
    }
    .signoff-card {
      border: 1.5px solid #475569;
      border-radius: 5px;
      padding: 10px;
      background: rgba(255, 255, 255, 0.96);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .signoff-role {
      font-size: 8pt;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #0f172a;
      border-bottom: 1px solid #cbd5e1;
      padding-bottom: 4px;
    }
    .field-group { display: flex; flex-direction: column; gap: 2px; }
    .field-label { font-size: 6.8pt; text-transform: uppercase; color: #64748b; font-weight: 700; letter-spacing: 0.04em; }
    .field-val { font-size: 8.5pt; font-weight: 600; color: #0f172a; border-bottom: 1px solid #94a3b8; padding-bottom: 2px; min-height: 15px; }
    .field-line { border-bottom: 1px solid #64748b; height: 15px; }
    .sig-box {
      border: 1px dashed #64748b;
      border-radius: 3px;
      height: 36px;
      background: #f8fafc;
      display: flex;
      align-items: flex-end;
      padding: 2px 6px;
      font-size: 6.5pt;
      color: #94a3b8;
    }
    .checkbox-list { font-size: 7pt; color: #334155; display: flex; flex-direction: column; gap: 3px; }
    .checkbox-row { display: flex; align-items: flex-start; gap: 5px; }
    .sq {
      display: inline-block;
      width: 9px;
      height: 9px;
      border: 1px solid #334155;
      margin-top: 1px;
      flex-shrink: 0;
      background: #ffffff;
    }

    .remarks-box {
      margin-top: 10px;
      border: 1px solid #94a3b8;
      border-radius: 4px;
      padding: 8px 10px;
      background: rgba(255, 255, 255, 0.96);
    }
    .ruled-line { border-bottom: 1px dotted #94a3b8; height: 16px; }

    .footer-disclaimer {
      margin-top: 14px;
      border-top: 1px solid #cbd5e1;
      padding-top: 8px;
      font-size: 7.2pt;
      color: #475569;
      display: flex;
      justify-content: space-between;
      gap: 12px;
    }

    @media print {
      html, body {
        background: #ffffff !important;
      }
      .no-print {
        display: none !important;
      }
      .sheet {
        margin: 0 !important;
        padding: 0 !important;
        max-width: none !important;
        box-shadow: none !important;
        overflow: visible !important;
      }
      .sheet-watermark {
        display: block !important;
      }
      .watermark-layer {
        display: none !important;
      }
      h2 { break-after: avoid; page-break-after: avoid; }
      tr { break-inside: avoid; page-break-inside: avoid; }
    }

    @media screen {
      .watermark-layer { display: none; }
    }

    @media screen and (max-width: 720px) {
      .sheet { margin: 8px; padding: 14px; }
      .meta-grid, .custody-stats { grid-template-columns: repeat(2, 1fr); }
      .two-col, .signoff-grid { grid-template-columns: 1fr; }
      .doc-header { flex-direction: column; }
      .doc-id-box { text-align: left; }
    }
  </style>
</head>
<body>
  ${toolbarHtml}
  <div class="watermark-layer" aria-hidden="true"></div>

  <main class="sheet">
    <div class="sheet-watermark" aria-hidden="true"></div>

    <div class="content">
      <div class="classification-strip">
        <span>${escapeHtml(watermarkText)}</span>
        <span>${bundle.caseRecord.isDemo ? 'Synthetic Training Prototype · Not Admissible Record' : 'Controlled Investigative Working Copy'}</span>
      </div>

      <header class="doc-header">
        <div>
          <div class="brand">
            <div class="crest" aria-hidden="true">CT</div>
            <div>
              <p class="brand-title">CYBERTRACE AI — FORENSIC DOSSIER</p>
              <p class="brand-sub">Evidence-Driven Cybercrime Triage &amp; Chain-of-Custody Report · TN Police Hackathon</p>
            </div>
          </div>
          <h1 class="case-title">${escapeHtml(bundle.caseRecord.caseNumber)} — ${escapeHtml(bundle.caseRecord.title)}</h1>
        </div>
        <div class="doc-id-box">
          <div><strong>CASE:</strong> ${escapeHtml(bundle.caseRecord.caseNumber)}</div>
          <div><strong>REPORT:</strong> ${escapeHtml(latestReport?.reportId || 'UNGENERATED')}</div>
          <div><strong>UTC:</strong> ${escapeHtml(generatedAtIso.replace('T', ' ').slice(0, 19))}Z</div>
        </div>
      </header>

      <section class="meta-grid" aria-label="Case Metadata">
        <div class="meta-cell">
          <div class="meta-label">Category</div>
          <div class="meta-val">${escapeHtml(categoryLabels[bundle.caseRecord.category] || bundle.caseRecord.category)}</div>
        </div>
        <div class="meta-cell">
          <div class="meta-label">Workflow Status</div>
          <div class="meta-val">${escapeHtml(bundle.caseRecord.status.toUpperCase())}</div>
        </div>
        <div class="meta-cell">
          <div class="meta-label">Evidence &amp; Flags</div>
          <div class="meta-val">${bundle.evidence.length} Files · ${missingCount}M / ${contradictionCount}C</div>
        </div>
        <div class="meta-cell">
          <div class="meta-label">Ledger Value (INR)</div>
          <div class="meta-val mono">₹${Math.round(txSummary.totalTransferredInr > 0 ? txSummary.totalTransferredInr : txSummary.highestClaimedAmountInr).toLocaleString('en-IN')}</div>
        </div>
      </section>

      <section class="two-col">
        <div>
          <h2>English Summary</h2>
          <div class="box">${escapeHtml(latestReport?.summaryEn || bundle.caseRecord.summaryEn || 'Not available')}</div>
        </div>
        <div>
          <h2>Tamil Summary (தமிழ் சுருக்கம்)</h2>
          <div class="box">${escapeHtml(latestReport?.summaryTa || bundle.caseRecord.summaryTa || 'Not available')}</div>
        </div>
      </section>

      <h2>
        <span>Verified Facts (Evidence-Cited)</span>
        <span class="sec-tag">${citationAudit ? `${citationAudit.groundedClaims}/${citationAudit.totalClaims} claims grounded in valid [EV:&lt;id&gt;] citations` : 'No generated report attached'}</span>
      </h2>
      <div class="box">${escapeHtml(latestReport?.verifiedFactsText || 'Not available')}</div>

      <h2>
        <span>AI-Generated Hypotheses</span>
        <span class="sec-tag">Tentative / Unverified — Separate from Verified Facts</span>
      </h2>
      <div class="box box-hyp">${escapeHtml(latestReport?.aiHypothesesText || 'Not available')}</div>

      <h2>
        <span>Unresolved Questions &amp; Missing-Evidence Recommendations</span>
        <span class="sec-tag">Recommendations only — never asserted as facts</span>
      </h2>
      <div class="box box-open">${escapeHtml(latestReport?.unresolvedQuestionsText || 'Not available')}</div>

      <h2>
        <span>Evidence Vault &amp; SHA-256 Digest Register</span>
        <span class="sec-tag">${verificationCount} verified · ${mismatchCount} mismatch</span>
      </h2>
      <table>
        <thead>
          <tr>
            <th>Evidence ID</th>
            <th>Label &amp; File</th>
            <th>Event Date</th>
            <th>Integrity</th>
            <th>SHA-256 Digest (64-Hex)</th>
          </tr>
        </thead>
        <tbody>${evRows}</tbody>
      </table>

      <!-- Chain-of-Custody Cryptographic Signature Block -->
      <section class="custody-block" aria-label="Chain-of-Custody Cryptographic Signature Block">
        <div class="custody-header">
          <div>
            <div class="custody-title">Chain-of-Custody Cryptographic Signature Block</div>
            <div class="sub">Deterministic root digest binding case ID, report metadata, and sorted evidence SHA-256 hashes</div>
          </div>
          <div class="seal-badge">SEAL: ${escapeHtml(shortSig)}</div>
        </div>

        <div class="digest-banner">
          <div class="digest-label">SHA-256 Custody Manifest Fingerprint</div>
          <div class="digest-hex">${escapeHtml(fingerprint)}</div>
          <div class="digest-formula">Formula: SHA-256(CYBERTRACE_CUSTODY_MANIFEST_V1 | caseNumber | caseId | reportMeta | COUNT | sorted(evidenceId:sha256Hash))</div>
        </div>

        <div class="custody-stats">
          <div class="custody-stat"><div class="meta-label">Algorithm</div><div class="meta-val mono">SHA-256</div></div>
          <div class="custody-stat"><div class="meta-label">Vaulted Items</div><div class="meta-val mono">${bundle.evidence.length} (${verificationCount} OK)</div></div>
          <div class="custody-stat"><div class="meta-label">Audit Events</div><div class="meta-val mono">${bundle.auditEvents.length} logged</div></div>
          <div class="custody-stat"><div class="meta-label">Source Mode</div><div class="meta-val">${escapeHtml(latestReport?.generatedBy === 'gemini_server' ? 'Gemini + Grounded' : 'Deterministic')}</div></div>
        </div>

        <table class="audit-table">
          <colgroup>
            <col style="width: 19%" />
            <col style="width: 24%" />
            <col style="width: 13%" />
            <col style="width: 18%" />
            <col style="width: 26%" />
          </colgroup>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Custody Action</th>
              <th>Actor</th>
              <th>Target</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>${auditRows}</tbody>
        </table>

        <p class="custody-note">
          <strong>Integrity Verification Notice:</strong> Recomputing the manifest formula over the exact listed Evidence IDs and SHA-256 digests must yield the identical 64-character fingerprint above. This checksum verifies internal tamper-evidence only; it does not constitute a statutory PKI/X.509 digital signature or Section 63 BSA / 65B certificate unless countersigned by authorized personnel.
        </p>
      </section>

      <!-- Investigator Sign-Off Fields -->
      <section class="signoff-section" aria-label="Investigator Sign-Off Fields">
        <h2>
          <span>Investigator &amp; Supervisory Sign-Off</span>
          <span class="sec-tag">Physical or Digital Attestation Lines</span>
        </h2>

        <div class="signoff-grid">
          <div class="signoff-card">
            <div class="signoff-role">1. Investigating Officer (I.O.)</div>
            <div class="field-group">
              <span class="field-label">Full Name</span>
              ${prefilledValue(investigatorName)}
            </div>
            <div class="field-group">
              <span class="field-label">Rank / Badge ID</span>
              ${prefilledValue(investigatorBadge)}
            </div>
            <div class="field-group">
              <span class="field-label">Unit / Cyber Station</span>
              ${prefilledValue(unitName)}
            </div>
            <div class="field-group">
              <span class="field-label">Signature</span>
              <div class="sig-box">Sign above</div>
            </div>
            <div class="field-group">
              <span class="field-label">Date &amp; Time</span>
              <div class="field-line"></div>
            </div>
          </div>

          <div class="signoff-card">
            <div class="signoff-role">2. Forensic Analyst</div>
            <div class="field-group">
              <span class="field-label">Analyst Name / ID</span>
              ${prefilledValue(analystName)}
            </div>
            <div class="checkbox-list">
              <div class="checkbox-row"><span class="sq"></span><span>SHA-256 digests re-verified</span></div>
              <div class="checkbox-row"><span class="sq"></span><span>Manifest seal matches vault</span></div>
              <div class="checkbox-row"><span class="sq"></span><span>Ambiguities &amp; deltas reviewed</span></div>
            </div>
            <div class="field-group">
              <span class="field-label">Signature</span>
              <div class="sig-box">Sign above</div>
            </div>
            <div class="field-group">
              <span class="field-label">Date &amp; Time</span>
              <div class="field-line"></div>
            </div>
          </div>

          <div class="signoff-card">
            <div class="signoff-role">3. Reviewing Officer</div>
            <div class="field-group">
              <span class="field-label">Supervisor Name / Rank</span>
              ${prefilledValue(reviewerName)}
            </div>
            <div class="checkbox-list">
              <div class="checkbox-row"><span class="sq"></span><span>Cleared for next lawful step</span></div>
              <div class="checkbox-row"><span class="sq"></span><span>Additional records requested</span></div>
              <div class="checkbox-row"><span class="sq"></span><span>Returned for clarification</span></div>
            </div>
            <div class="field-group">
              <span class="field-label">Signature &amp; Official Seal</span>
              <div class="sig-box">Sign / stamp above</div>
            </div>
            <div class="field-group">
              <span class="field-label">Date &amp; Time</span>
              <div class="field-line"></div>
            </div>
          </div>
        </div>

        <div class="remarks-box">
          <div class="field-label">Supervisory Remarks / Follow-Up Directives</div>
          <div class="ruled-line"></div>
          <div class="ruled-line"></div>
          <div class="ruled-line"></div>
        </div>
      </section>

      <footer class="footer-disclaimer">
        <span>CYBERTRACE AI · ${bundle.caseRecord.isDemo ? 'Synthetic training data only — no real victim/suspect information.' : 'Do not infer guilt from automated triage outputs.'}</span>
        <span class="mono">Manifest: ${escapeHtml(shortSig)}…</span>
      </footer>
    </div>
  </main>
</body>
</html>`;
}
