import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  auditReportClaimCitations,
  buildCaseCsvExport,
  buildChronologicalTimelineGroups,
  buildContradictionComparisons,
  buildDeterministicReport,
  buildGraphFromEntities,
  buildTimelineFromEntities,
  computeSha256Hex,
  detectContradictions,
  detectLanguage,
  evaluateMissingEvidence,
  extractEntitiesDeterministic,
  extractTransactionHopsFromText,
  normalizeDateString,
  normalizeIndianPhone,
  reconstructTransactionFlows,
  validateAndGroundAiClaims,
} from './forensics';
import type { EvidenceItem, ExtractedEntity, InvestigationCase, InvestigationFinding } from './types';
import { clampText } from './validation';
import { buildDemoCaseBundles } from './demoCases';

test('computeSha256Hex matches Node crypto SHA-256 digest deterministically', async () => {
  const payload = 'CYBERTRACE AI synthetic evidence payload — தமிழ்';
  const expected = crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
  const actual = await computeSha256Hex(payload);
  assert.equal(actual, expected);
  assert.equal(actual.length, 64);
});

test('detectLanguage accurately classifies English, Tamil, and mixed text', () => {
  assert.equal(detectLanguage('Complaint received for unauthorized UPI debit.'), 'en');
  assert.equal(detectLanguage('மின் இணைப்பு துண்டிக்கப்படும் என்ற போலியான குறுஞ்செய்தி'), 'ta');
  assert.equal(detectLanguage('புகார் சுருக்கம்: Complainant lost INR 50,000 via UPI phishing link.'), 'mixed');
});

test('extractEntitiesDeterministic extracts phones, emails, URLs, UTRs, dates, amounts, and UPI handles', () => {
  const sample =
    'On 08/12/2026 caller +91 98401 22310 emailed alerts@demo-bank.example with https://fake-pay.example/login. ' +
    'Transferred Rs. 24,500 to scammer@ybl via UTR 634218904411.';
  const entities = extractEntitiesDeterministic({
    caseId: 'c1',
    ownerId: 'u1',
    evidenceId: 'ev1',
    text: sample,
    nowIso: '2026-12-10T00:00:00.000Z',
  });

  const types = new Set(entities.map((e) => e.type));
  assert.ok(types.has('date'));
  assert.ok(types.has('phone'));
  assert.ok(types.has('email'));
  assert.ok(types.has('url'));
  assert.ok(types.has('amount'));
  assert.ok(types.has('account'));
  assert.ok(types.has('transaction'));

  const phone = entities.find((e) => e.type === 'phone');
  assert.equal(phone?.normalizedValue, '+91-9840122310');

  const url = entities.find((e) => e.type === 'url');
  assert.ok(url?.normalizedValue.startsWith('hxxps://'));

  const amount = entities.find((e) => e.type === 'amount');
  assert.equal(amount?.amountInr, 24500);
});

test('transaction flow reconstruction computes exact sums and flags duplicate UTRs', () => {
  const csv = [
    'date,from,to,amount,reference',
    '2026-12-08 10:00,a@oksbi,b@ybl,15000,UTR11112222',
    '2026-12-08 11:00,b@ybl,c@okaxis,25000,UTR11112222',
  ].join('\n');

  const hops = extractTransactionHopsFromText({
    caseId: 'c1',
    ownerId: 'u1',
    evidenceId: 'ev_csv',
    text: csv,
  });
  assert.equal(hops.length, 2);

  const summary = reconstructTransactionFlows([], hops);
  assert.equal(summary.totalTransferredInr, 40000);
  assert.deepEqual(summary.duplicateRefs, ['UTR11112222']);
  assert.equal(summary.uniqueAccounts.length, 3);
});

test('demo case 041 produces aligned timeline and graph IDs plus missing evidence and contradictions', async () => {
  const bundles = await buildDemoCaseBundles('test_officer');
  assert.equal(bundles.length, 4);

  const case041 = bundles.find((b) => b.caseRecord.caseId === 'demo_case_041')!;
  assert.ok(case041);
  const timeline = buildTimelineFromEntities(case041.evidence, case041.entities, case041.findings);
  const graph = buildGraphFromEntities(case041.caseRecord, case041.evidence, case041.entities, case041.findings);

  assert.ok(timeline.length >= case041.evidence.length);
  assert.ok(graph.nodes.some((n) => n.type === 'case'));
  assert.ok(graph.nodes.some((n) => n.type === 'evidence' && n.sourceEvidenceId === 'ev_041_complaint'));
  assert.ok(graph.edges.some((e) => e.kind === 'transfer'));

  const missing = evaluateMissingEvidence({
    caseId: case041.caseRecord.caseId,
    ownerId: 'test_officer',
    category: case041.caseRecord.category,
    evidence: case041.evidence,
    entities: case041.entities,
    hops: case041.findings.filter((f) => f.kind === 'transaction_hop'),
  });
  assert.ok(missing.length >= 2);

  const contradictions = detectContradictions({
    caseId: case041.caseRecord.caseId,
    ownerId: 'test_officer',
    evidence: case041.evidence,
    entities: case041.entities,
    hops: case041.findings.filter((f) => f.kind === 'transaction_hop'),
  });
  assert.ok(contradictions.length >= 2);
  assert.ok(contradictions.every((c) => Boolean(c.primaryEvidenceId)));

  // Regression: Case 041 account nodes are deduplicated in graph
  const accountLabels = graph.nodes.filter((n) => n.type === 'account').map((n) => n.label.toLowerCase());
  assert.equal(new Set(accountLabels).size, accountLabels.length);

  // Regression: Case 042 narrative does not double-count CSV ledger transfers (14k+32k+48k+48k = 142k)
  const case042 = bundles.find((b) => b.caseRecord.caseId === 'demo_case_042')!;
  assert.ok(case042);
  assert.equal(case042.caseRecord.totalDisputedAmountInr, 142000);
});

test('buildCaseCsvExport neutralizes spreadsheet formula injection prefixes', async () => {
  const bundles = await buildDemoCaseBundles('test_officer');
  const sample = bundles[0];
  const poisonedEntity = {
    ...sample.entities[0],
    entityId: 'ent_formula_test',
    normalizedValue: '=HYPERLINK("https://evil.example","Click")',
    contextSnippet: '+91-98401-12345',
  };
  const csv = buildCaseCsvExport({
    caseRecord: sample.caseRecord,
    evidence: sample.evidence,
    entities: [poisonedEntity],
    findings: [],
  });
  assert.ok(csv.includes('"\'=HYPERLINK(""https://evil.example"",""Click"")"'));
  assert.ok(csv.includes('"\'+91-98401-12345"'));
});

test('clamped extractedText SHA-256 matches server verification digest', async () => {
  const longText = `Complaint header\n${'A'.repeat(13000)}`;
  const stored = clampText(longText, 12000);
  const clientDigest = await computeSha256Hex(stored);
  const serverDigest = crypto.createHash('sha256').update(stored, 'utf8').digest('hex');
  assert.equal(clientDigest, serverDigest);
  assert.notEqual(clientDigest, crypto.createHash('sha256').update(longText, 'utf8').digest('hex'));
});

test('buildChronologicalTimelineGroups normalizes DD/MM/YYYY and YYYY-MM-DD, groups by date, and anchors undated at end', () => {
  const nowIso = '2026-12-10T00:00:00.000Z';
  const evidence: EvidenceItem[] = [
    {
      evidenceId: 'ev_dmy',
      caseId: 'c_tl',
      ownerId: 'u1',
      label: 'Complaint Copy',
      fileName: 'complaint_08dec.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 2048,
      sourceType: 'pdf_upload',
      sha256Hash: 'a'.repeat(64),
      integrityStatus: 'verified',
      extractedText: 'Initial phishing SMS received.',
      eventDate: '08/12/2026 09:30',
      uploadedBy: 'u1',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      evidenceId: 'ev_undated',
      caseId: 'c_tl',
      ownerId: 'u1',
      label: 'Undated Screenshot',
      fileName: 'screen_grab.txt',
      mimeType: 'text/plain',
      sizeBytes: 512,
      sourceType: 'txt_upload',
      sha256Hash: 'b'.repeat(64),
      integrityStatus: 'pending',
      extractedText: 'Screenshot without metadata timestamp.',
      eventDate: '',
      uploadedBy: 'u1',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      evidenceId: 'ev_iso',
      caseId: 'c_tl',
      ownerId: 'u1',
      label: 'Bank Statement CSV',
      fileName: 'ledger_dec09.csv',
      mimeType: 'text/csv',
      sizeBytes: 1024,
      sourceType: 'csv_upload',
      sha256Hash: 'c'.repeat(64),
      integrityStatus: 'verified',
      extractedText: 'Statement rows attached.',
      eventDate: '2026-12-09 14:15',
      uploadedBy: 'u1',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];

  const findings: InvestigationFinding[] = [
    {
      findingId: 'hop_1',
      caseId: 'c_tl',
      ownerId: 'u1',
      kind: 'transaction_hop',
      title: 'Transfer DUPREF99',
      description: 'First hop.',
      severity: 'medium',
      resolved: false,
      primaryEvidenceId: 'ev_iso',
      secondaryEvidenceId: '',
      fromAccount: 'victim@oksbi',
      toAccount: 'mule1@ybl',
      amountInr: 15000.5,
      referenceId: 'DUPREF99',
      eventDate: '2026-12-08 11:00',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      findingId: 'hop_2',
      caseId: 'c_tl',
      ownerId: 'u1',
      kind: 'transaction_hop',
      title: 'Transfer DUPREF99',
      description: 'Duplicate ref hop.',
      severity: 'high',
      resolved: false,
      primaryEvidenceId: 'ev_iso',
      secondaryEvidenceId: '',
      fromAccount: 'mule1@ybl',
      toAccount: 'mule2@okaxis',
      amountInr: 25000.25,
      referenceId: 'dupref99',
      eventDate: '09/12/2026 16:45',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      findingId: 'miss_1',
      caseId: 'c_tl',
      ownerId: 'u1',
      kind: 'missing_evidence',
      title: 'CDR missing',
      description: 'Should not appear on chronological timeline.',
      severity: 'high',
      resolved: false,
      primaryEvidenceId: 'ev_dmy',
      secondaryEvidenceId: '',
      fromAccount: '',
      toAccount: '',
      amountInr: 0,
      referenceId: '',
      eventDate: '2026-12-07',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];

  // Ascending order: 2026-12-08, 2026-12-09, undated
  const asc = buildChronologicalTimelineGroups({ evidence, findings, sortOrder: 'asc' });
  assert.equal(asc.visibleCount, 5);
  assert.equal(asc.totalEvidenceCount, 3);
  assert.equal(asc.totalTransactionCount, 2);
  assert.equal(asc.totalAmountInr, 40000.75);
  assert.equal(asc.dateSpanLabel, '08 Dec 2026 – 09 Dec 2026');
  assert.deepEqual(
    asc.groups.map((g) => g.dateKey),
    ['2026-12-08', '2026-12-09', 'undated']
  );
  assert.equal(asc.groups[0].totalAmountInr, 15000.5);
  assert.deepEqual(
    asc.groups[0].events.map((e) => e.id),
    ['tl_ev_ev_dmy', 'tl_tx_hop_1']
  );
  assert.equal(asc.groups[2].isUndated, true);
  assert.equal(asc.groups[2].displayDate, 'Date not available');

  // Descending order: 2026-12-09, 2026-12-08, undated STILL anchored at the end
  const desc = buildChronologicalTimelineGroups({ evidence, findings, sortOrder: 'desc' });
  assert.deepEqual(
    desc.groups.map((g) => g.dateKey),
    ['2026-12-09', '2026-12-08', 'undated']
  );
  assert.deepEqual(
    desc.groups[0].events.map((e) => e.id),
    ['tl_tx_hop_2', 'tl_ev_ev_iso']
  );

  // Type filter: evidence only
  const evOnly = buildChronologicalTimelineGroups({ evidence, findings, typeFilter: 'evidence' });
  assert.equal(evOnly.visibleCount, 3);
  assert.equal(evOnly.totalAmountInr, 0);
  assert.ok(evOnly.groups.every((g) => g.events.every((e) => e.kind === 'evidence')));

  // Type filter: transactions only
  const txOnly = buildChronologicalTimelineGroups({ evidence, findings, typeFilter: 'transaction' });
  assert.equal(txOnly.visibleCount, 2);
  assert.equal(txOnly.totalAmountInr, 40000.75);

  // Duplicate UTR flag preserved even when filtered down to a single transaction via search
  const singleDup = buildChronologicalTimelineGroups({
    evidence,
    findings,
    typeFilter: 'transaction',
    searchQuery: 'mule2@okaxis',
  });
  assert.equal(singleDup.visibleCount, 1);
  assert.equal(singleDup.dateSpanLabel, '09 Dec 2026');
  assert.equal(singleDup.groups[0].events[0].transactionDetail?.isDuplicateRef, true);

  // Search matching filename (case-insensitive)
  const byFile = buildChronologicalTimelineGroups({
    evidence,
    findings,
    searchQuery: 'COMPLAINT_08DEC',
  });
  assert.equal(byFile.visibleCount, 1);
  assert.equal(byFile.groups[0].events[0].sourceEvidenceId, 'ev_dmy');
});

test('buildChronologicalTimelineGroups handles same-timestamp tie-breaking deterministically', () => {
  const nowIso = '2026-12-10T00:00:00.000Z';
  const evidence: EvidenceItem[] = [
    {
      evidenceId: 'ev_b',
      caseId: 'c_tie',
      ownerId: 'u1',
      label: 'Item B',
      fileName: 'b.txt',
      mimeType: 'text/plain',
      sizeBytes: 10,
      sourceType: 'txt_upload',
      sha256Hash: '1'.repeat(64),
      integrityStatus: 'pending',
      extractedText: 'b',
      eventDate: '2026-12-08 10:00',
      uploadedBy: 'u1',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      evidenceId: 'ev_a',
      caseId: 'c_tie',
      ownerId: 'u1',
      label: 'Item A',
      fileName: 'a.txt',
      mimeType: 'text/plain',
      sizeBytes: 10,
      sourceType: 'txt_upload',
      sha256Hash: '2'.repeat(64),
      integrityStatus: 'pending',
      extractedText: 'a',
      eventDate: '2026-12-08 10:00',
      uploadedBy: 'u1',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];
  const hop: InvestigationFinding = {
    findingId: 'hop_same_time',
    caseId: 'c_tie',
    ownerId: 'u1',
    kind: 'transaction_hop',
    title: 'Transfer SAME1234',
    description: 'Same time hop',
    severity: 'low',
    resolved: false,
    primaryEvidenceId: 'ev_a',
    secondaryEvidenceId: '',
    fromAccount: 'x@ybl',
    toAccount: 'y@okaxis',
    amountInr: 1000,
    referenceId: 'SAME1234',
    eventDate: '2026-12-08 10:00',
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  const asc = buildChronologicalTimelineGroups({ evidence, findings: [hop], sortOrder: 'asc' });
  assert.deepEqual(
    asc.groups[0].events.map((e) => e.id),
    ['tl_ev_ev_a', 'tl_ev_ev_b', 'tl_tx_hop_same_time']
  );

  const desc = buildChronologicalTimelineGroups({ evidence, findings: [hop], sortOrder: 'desc' });
  assert.deepEqual(
    desc.groups[0].events.map((e) => e.id),
    ['tl_tx_hop_same_time', 'tl_ev_ev_b', 'tl_ev_ev_a']
  );
});

test('conflicting dates across narrative docs and side-by-side comparisons preserve verbatim excerpts', () => {
  const nowIso = '2026-12-15T00:00:00.000Z';
  const evidence: EvidenceItem[] = [
    {
      evidenceId: 'ev_stmt_a',
      caseId: 'c_date',
      ownerId: 'u1',
      label: 'Initial Statement A',
      fileName: 'stmt_a.txt',
      mimeType: 'text/plain',
      sizeBytes: 120,
      sha256Hash: 'a'.repeat(64),
      sourceType: 'pasted_text',
      integrityStatus: 'verified',
      extractedText: 'Incident occurred on 14/12/2026 with call from +91 98401 22310.',
      uploadedBy: 'u1',
      eventDate: '2026-12-14',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      evidenceId: 'ev_stmt_b',
      caseId: 'c_date',
      ownerId: 'u1',
      label: 'Follow-up Statement B',
      fileName: 'stmt_b.txt',
      mimeType: 'text/plain',
      sizeBytes: 120,
      sha256Hash: 'b'.repeat(64),
      sourceType: 'txt_upload',
      integrityStatus: 'verified',
      extractedText: 'Follow-up notes state contact began on 16/12/2026 via +91 90031 77812.',
      uploadedBy: 'u1',
      eventDate: '2026-12-16',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];
  const entities = evidence.flatMap((ev) =>
    extractEntitiesDeterministic({
      caseId: 'c_date',
      ownerId: 'u1',
      evidenceId: ev.evidenceId,
      text: ev.extractedText,
      fallbackDate: ev.eventDate,
      nowIso,
    })
  );
  const contradictions = detectContradictions({
    caseId: 'c_date',
    ownerId: 'u1',
    evidence,
    entities,
    hops: [],
    nowIso,
  });

  const dateConflict = contradictions.find((c) => c.title.includes('Conflicting event dates'));
  assert.ok(dateConflict, 'Expected conflicting event date contradiction');
  assert.equal(dateConflict.primaryEvidenceId, 'ev_stmt_a');
  assert.equal(dateConflict.secondaryEvidenceId, 'ev_stmt_b');

  const comparisons = buildContradictionComparisons(contradictions, evidence, entities);
  const dateComp = comparisons.find((c) => c.conflictType === 'date_conflict');
  assert.ok(dateComp);
  assert.equal(dateComp.primarySource?.evidenceId, 'ev_stmt_a');
  assert.equal(dateComp.secondarySource?.evidenceId, 'ev_stmt_b');
  assert.ok(dateComp.primarySource?.excerpt.includes('14/12/2026'));
  assert.ok(dateComp.secondarySource?.excerpt.includes('16/12/2026'));
});

test('conflicting duplicate transactions escalate to high severity and preserve both source IDs', () => {
  const nowIso = '2026-12-15T00:00:00.000Z';
  const evidence: EvidenceItem[] = [
    {
      evidenceId: 'ev_csv_1',
      caseId: 'c_dup',
      ownerId: 'u1',
      label: 'Bank Export 1',
      fileName: 'exp1.csv',
      mimeType: 'text/csv',
      sizeBytes: 80,
      sha256Hash: '1'.repeat(64),
      sourceType: 'csv_upload',
      integrityStatus: 'verified',
      extractedText: 'date,from,to,amount,reference\n2026-12-10 10:00,a@oksbi,b@ybl,10000,utr88887777',
      uploadedBy: 'u1',
      eventDate: '2026-12-10',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      evidenceId: 'ev_csv_2',
      caseId: 'c_dup',
      ownerId: 'u1',
      label: 'Bank Export 2',
      fileName: 'exp2.csv',
      mimeType: 'text/csv',
      sizeBytes: 80,
      sha256Hash: '2'.repeat(64),
      sourceType: 'csv_upload',
      integrityStatus: 'verified',
      extractedText: 'date,from,to,amount,reference\n2026-12-10 10:05,a@oksbi,c@okaxis,22000,UTR88887777',
      uploadedBy: 'u1',
      eventDate: '2026-12-10',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];
  const hops = evidence.flatMap((ev) =>
    extractTransactionHopsFromText({
      caseId: 'c_dup',
      ownerId: 'u1',
      evidenceId: ev.evidenceId,
      text: ev.extractedText,
      nowIso,
    })
  );
  const contradictions = detectContradictions({
    caseId: 'c_dup',
    ownerId: 'u1',
    evidence,
    entities: [],
    hops,
    nowIso,
  });
  const dupConflict = contradictions.find((c) => c.title.includes('Conflicting duplicate transaction reference'));
  assert.ok(dupConflict, 'Expected high-severity conflicting duplicate UTR');
  assert.equal(dupConflict.severity, 'high');
  assert.equal(dupConflict.primaryEvidenceId, 'ev_csv_1');
  assert.equal(dupConflict.secondaryEvidenceId, 'ev_csv_2');
});

test('missing and impossible timestamps are never fabricated from upload createdAt and raise recommendations', () => {
  const nowIso = '2026-12-20T12:00:00.000Z';
  assert.equal(normalizeDateString('31/02/2026'), '');
  assert.equal(normalizeDateString('2026-13-40'), '');
  assert.equal(normalizeDateString('2026-12-08 02:15 PM'), '2026-12-08 14:15');

  const evidence: EvidenceItem[] = [
    {
      evidenceId: 'ev_nodate',
      caseId: 'c_ts',
      ownerId: 'u1',
      label: 'No Timestamp Note',
      fileName: 'note.txt',
      mimeType: 'text/plain',
      sizeBytes: 40,
      sha256Hash: '3'.repeat(64),
      sourceType: 'txt_upload',
      integrityStatus: 'verified',
      extractedText: 'SMS message without any date.',
      uploadedBy: 'u1',
      eventDate: '',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      evidenceId: 'ev_bad_date',
      caseId: 'c_ts',
      ownerId: 'u1',
      label: 'Invalid Calendar Date',
      fileName: 'bad.txt',
      mimeType: 'text/plain',
      sizeBytes: 40,
      sha256Hash: '4'.repeat(64),
      sourceType: 'txt_upload',
      integrityStatus: 'verified',
      extractedText: 'Alleged date 31/02/2026.',
      uploadedBy: 'u1',
      eventDate: '31/02/2026',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];

  const timeline = buildTimelineFromEntities(evidence, [], []);
  assert.equal(timeline[0].timestamp, 'Not available');
  assert.equal(timeline[1].timestamp, 'Not available');

  const groups = buildChronologicalTimelineGroups({ evidence, findings: [] });
  assert.equal(groups.groups.length, 1);
  assert.equal(groups.groups[0].isUndated, true);
  assert.equal(groups.groups[0].displayDate, 'Date not available');

  const missing = evaluateMissingEvidence({
    caseId: 'c_ts',
    ownerId: 'u1',
    category: 'other',
    evidence,
    entities: [],
    hops: [],
    nowIso,
  });
  assert.ok(missing.every((m) => m.title.startsWith('Recommendation:')));
  assert.ok(missing.some((m) => m.title.includes('missing explicit event timestamps')));
});

test('ambiguous entities are flagged while preserving raw spans and consistent normalization', () => {
  assert.equal(normalizeIndianPhone('09840122310'), '+91-9840122310');
  assert.equal(normalizeIndianPhone('+91 98401 22310'), '+91-9840122310');
  assert.equal(normalizeIndianPhone('9840122310'), '+91-9840122310');

  const text = 'Event on 04/05/2026. Reference code 9840122310. Alias: Support. Link: https://demo.example/pay).';
  const entities = extractEntitiesDeterministic({
    caseId: 'c_amb',
    ownerId: 'u1',
    evidenceId: 'ev_amb',
    text,
    nowIso: '2026-12-20T00:00:00.000Z',
  });

  const dateEnt = entities.find((e) => e.type === 'date');
  assert.equal(dateEnt?.rawValue, '04/05/2026');
  assert.equal(dateEnt?.normalizedValue, '2026-05-04');
  assert.equal(dateEnt?.status, 'flagged');
  assert.ok(dateEnt?.contextSnippet.includes('Ambiguous date'));

  const aliasEnt = entities.find((e) => e.type === 'person_alias');
  assert.equal(aliasEnt?.status, 'flagged');
  assert.equal(aliasEnt?.rawValue, 'Alias: Support');

  const phoneEnt = entities.find((e) => e.type === 'phone');
  assert.equal(phoneEnt?.normalizedValue, '+91-9840122310');
  assert.equal(phoneEnt?.status, 'flagged');

  const urlEnt = entities.find((e) => e.type === 'url');
  assert.equal(urlEnt?.rawValue, 'https://demo.example/pay');
  assert.equal(urlEnt?.normalizedValue, 'hxxps://demo[.]example/pay');
  assert.equal(urlEnt?.sourceEvidenceId, 'ev_amb');
});

test('validateAndGroundAiClaims downgrades unsupported factual claims and keeps hypotheses separate', () => {
  const aiPayload = {
    summaryEn: 'Synthetic summary.',
    summaryTa: 'மாதிரி சுருக்கம்.',
    verifiedFacts: [
      {
        statement: 'Complainant reported a call from +91-98401-22310.',
        evidenceIds: ['ev_real_1', 'ev_hallucinated_99'],
        uncertainty: 'low' as const,
      },
      {
        statement: 'Suspect withdrew cash at ATM #42 in Madurai.',
        evidenceIds: ['ev_fabricated_00'],
        uncertainty: 'low' as const,
      },
    ],
    aiHypotheses: [
      {
        statement: 'Accounts may be linked via rapid pass-through transfers.',
        evidenceIds: ['ev_real_1', 'ev_fake_2'],
        uncertainty: 'low' as const,
      },
    ],
    unresolvedQuestions: ['Confirm lawful bank response.'],
    suggestedMissingEvidence: [
      {
        title: 'ATM CCTV footage',
        reason: 'Not present in current evidence.',
        severity: 'medium' as const,
      },
    ],
    uncertaintyNote: 'Preliminary review.',
  };

  const { grounded, removedCitationIds, downgradedClaims } = validateAndGroundAiClaims(
    aiPayload,
    new Set(['ev_real_1'])
  );

  assert.equal(grounded.verifiedFacts.length, 1);
  assert.deepEqual(grounded.verifiedFacts[0].evidenceIds, ['ev_real_1']);
  assert.equal(downgradedClaims.length, 1);
  assert.ok(removedCitationIds.includes('ev_fabricated_00'));
  assert.ok(removedCitationIds.includes('ev_hallucinated_99'));
  assert.ok(
    grounded.unresolvedQuestions.some((q) => q.includes('Unsupported AI claim removed from Facts'))
  );
  // Hypotheses keep at least medium uncertainty and stripped citations
  assert.deepEqual(grounded.aiHypotheses[0].evidenceIds, ['ev_real_1']);
  assert.equal(grounded.aiHypotheses[0].uncertainty, 'medium');
  // Missing evidence suggestion framed as recommendation
  assert.ok(grounded.suggestedMissingEvidence[0].title.startsWith('Recommendation:'));
  assert.ok(grounded.uncertaintyNote.includes('1 unsupported factual claim(s)'));
});

test('graph builds edges only from documented relationships and report audit flags uncited claims', () => {
  const nowIso = '2026-12-20T00:00:00.000Z';
  const caseRecord: InvestigationCase = {
    caseId: 'c_doc',
    ownerId: 'u1',
    caseNumber: 'TN-CYB-2026-900',
    title: 'Documented Provenance Case',
    category: 'upi_phishing',
    status: 'analyzing',
    summaryEn: '',
    summaryTa: '',
    complaintLanguage: 'en',
    isDemo: true,
    evidenceCount: 1,
    entityCount: 1,
    missingEvidenceCount: 0,
    contradictionCount: 0,
    totalDisputedAmountInr: 1000,
    lastPipelineStage: 'verify',
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  const evidence: EvidenceItem[] = [
    {
      evidenceId: 'ev_valid',
      caseId: 'c_doc',
      ownerId: 'u1',
      label: 'Valid Source',
      fileName: 'valid.txt',
      mimeType: 'text/plain',
      sizeBytes: 30,
      sha256Hash: '5'.repeat(64),
      sourceType: 'pasted_text',
      integrityStatus: 'verified',
      extractedText: 'Call +91-98401-22310.',
      uploadedBy: 'u1',
      eventDate: '2026-12-10',
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];
  const orphanEntity: ExtractedEntity = {
    entityId: 'ent_orphan',
    caseId: 'c_doc',
    ownerId: 'u1',
    type: 'phone',
    rawValue: '+91-90000-11111',
    normalizedValue: '+91-9000011111',
    sourceEvidenceId: 'ev_missing',
    contextSnippet: 'orphan',
    status: 'extracted',
    eventTimestamp: '',
    amountInr: 0,
    createdAt: nowIso,
  };
  const ungroundedHop: InvestigationFinding = {
    findingId: 'hop_orphan',
    caseId: 'c_doc',
    ownerId: 'u1',
    kind: 'transaction_hop',
    title: 'Orphan transfer',
    description: 'Missing evidence ref',
    severity: 'medium',
    resolved: false,
    primaryEvidenceId: 'ev_nonexistent',
    secondaryEvidenceId: '',
    fromAccount: 'Unknown Source',
    toAccount: 'mule@ybl',
    amountInr: 5000,
    referenceId: 'UTR00009999',
    eventDate: '2026-12-10',
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  const graph = buildGraphFromEntities(caseRecord, evidence, [orphanEntity], [ungroundedHop]);
  assert.ok(!graph.nodes.some((n) => n.id.includes('orphan')));
  assert.ok(!graph.edges.some((e) => e.kind === 'transfer'));
  assert.ok(graph.edges.every((e) => Boolean(e.evidenceId && e.relationBasis)));

  const detReport = buildDeterministicReport({
    caseRecord,
    evidence,
    entities: [],
    findings: [ungroundedHop],
    nowIso,
  });
  const detAudit = auditReportClaimCitations(detReport, evidence);
  assert.equal(detAudit.ungroundedClaims, 0);
  assert.ok(detReport.unresolvedQuestionsText.includes('excluded from Facts'));

  const badAudit = auditReportClaimCitations(
    {
      verifiedFactsText: '1. [EV:ev_valid] Logged intake.\n2. [EV:ev_fake] Invented fact.\n3. Uncited claim.',
    },
    evidence
  );
  assert.equal(badAudit.totalClaims, 3);
  assert.equal(badAudit.groundedClaims, 1);
  assert.equal(badAudit.ungroundedClaims, 2);
  assert.deepEqual(badAudit.invalidCitationIds, ['ev_fake']);
});
