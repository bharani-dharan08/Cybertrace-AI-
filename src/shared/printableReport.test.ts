import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { buildDemoCaseBundles } from './demoCases.ts';
import {
  buildCustodyManifestCanonical,
  buildPrintableCaseReportHtml,
  computeCustodyManifestHash,
  formatFingerprintBlocks,
} from './printableReport.ts';

test('computeCustodyManifestHash is deterministic, order-independent, and tamper-sensitive', async () => {
  const bundles = await buildDemoCaseBundles('demo_officer');
  const showcase = bundles.find((b) => b.caseRecord.caseId === 'demo_case_showcase')!;

  const canonical = buildCustodyManifestCanonical(showcase);
  const expected = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  const actual = await computeCustodyManifestHash(showcase);
  assert.equal(actual, expected);
  assert.equal(actual.length, 64);

  // Reordering evidence must yield the exact same manifest digest
  const reversed = {
    ...showcase,
    evidence: [...showcase.evidence].reverse(),
  };
  assert.equal(await computeCustodyManifestHash(reversed), actual);

  // Altering a single evidence SHA-256 must alter the manifest digest
  const tampered = {
    ...showcase,
    evidence: showcase.evidence.map((ev, idx) =>
      idx === 0 ? { ...ev, sha256Hash: '0'.repeat(64) } : ev
    ),
  };
  assert.notEqual(await computeCustodyManifestHash(tampered), actual);

  assert.equal(formatFingerprintBlocks(actual).split(' ').length, 8);
});

test('buildPrintableCaseReportHtml renders watermarks, @media print rules, custody signature block, and sign-off fields', async () => {
  const bundles = await buildDemoCaseBundles('demo_officer');
  const showcase = bundles.find((b) => b.caseRecord.caseId === 'demo_case_showcase')!;
  const manifestHash = await computeCustodyManifestHash(showcase);

  const html = buildPrintableCaseReportHtml(showcase, manifestHash, {
    watermarkText: 'SYNTHETIC DEMO · NOT OFFICIAL RECORD',
    investigatorName: 'Insp. R. Kavitha (Demo)',
    investigatorBadge: 'TN-CYB-DEMO-09',
    unitName: 'Cyber Crime Training Unit',
    analystName: 'Analyst M. Arun (Demo)',
    reviewerName: 'DSP S. Priya (Demo)',
    generatedAtIso: '2026-12-23T12:00:00.000Z',
    includePrintToolbar: true,
  });

  assert.ok(html.includes('@page {'));
  assert.ok(html.includes('@media print {'));
  assert.ok(html.includes('watermark-layer'));
  assert.ok(html.includes('SYNTHETIC DEMO · NOT OFFICIAL RECORD'));
  assert.ok(html.includes('data:image/svg+xml;charset=utf-8,'));
  assert.ok(html.includes('Chain-of-Custody Cryptographic Signature Block'));
  assert.ok(html.includes(formatFingerprintBlocks(manifestHash)));
  assert.ok(html.includes(`SEAL: ${manifestHash.slice(0, 16).toUpperCase()}`));
  assert.ok(html.includes('1. Investigating Officer (I.O.)'));
  assert.ok(html.includes('2. Forensic Analyst'));
  assert.ok(html.includes('3. Reviewing Officer'));
  assert.ok(html.includes('Insp. R. Kavitha (Demo)'));
  assert.ok(html.includes('TN-CYB-DEMO-09'));
  assert.ok(html.includes('Cyber Crime Training Unit'));
  assert.ok(html.includes('Analyst M. Arun (Demo)'));
  assert.ok(html.includes('DSP S. Priya (Demo)'));
  assert.ok(html.includes('Supervisory Remarks / Follow-Up Directives'));
  assert.ok(html.includes('Print / Save as PDF'));
});

test('buildPrintableCaseReportHtml escapes XSS payloads in watermark, case metadata, and officer sign-off fields', async () => {
  const bundles = await buildDemoCaseBundles('demo_officer');
  const showcase = bundles.find((b) => b.caseRecord.caseId === 'demo_case_showcase')!;
  const xss = '<script>alert("xss")</script><img src=x onerror=alert(1)>';
  const poisonedBundle = {
    ...showcase,
    caseRecord: { ...showcase.caseRecord, title: `Case ${xss}` },
    evidence: showcase.evidence.map((ev, i) =>
      i === 0 ? { ...ev, label: `Label ${xss}` } : ev
    ),
  };
  const manifestHash = await computeCustodyManifestHash(poisonedBundle);

  const html = buildPrintableCaseReportHtml(poisonedBundle, manifestHash, {
    watermarkText: xss,
    investigatorName: xss,
    investigatorBadge: xss,
    unitName: xss,
    analystName: xss,
    reviewerName: xss,
    includePrintToolbar: false,
  });

  assert.ok(!html.includes('<script>alert'));
  assert.ok(!html.includes('<img src=x onerror='));
  assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  assert.ok(!html.includes('onclick="window.print()"'));
});
