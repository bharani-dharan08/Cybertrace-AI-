import test from 'node:test';
import assert from 'node:assert/strict';
import {
  aiAnalysisResponseSchema,
  createCaseInputSchema,
  defangUrl,
  isSafeHttpUrl,
  sanitizeId,
} from './validation';

test('createCaseInputSchema enforces case number pattern and minimum complaint length', () => {
  const valid = createCaseInputSchema.safeParse({
    caseNumber: 'TN-CYB-2026-100',
    title: 'Sample Phishing Intake',
    category: 'upi_phishing',
    complaintText: 'Synthetic phishing SMS received on 2026-12-20 requesting UPI approval.',
  });
  assert.equal(valid.success, true);

  const badNumber = createCaseInputSchema.safeParse({
    caseNumber: 'bad case id!!',
    title: 'Test Case',
    category: 'upi_phishing',
    complaintText: 'Valid synthetic text content for testing.',
  });
  assert.equal(badNumber.success, false);
});

test('aiAnalysisResponseSchema rejects malformed model outputs', () => {
  const valid = aiAnalysisResponseSchema.safeParse({
    summaryEn: 'Preliminary English summary.',
    summaryTa: 'ஆரம்பநிலை தமிழ் சுருக்கம்.',
    verifiedFacts: [{ statement: 'Evidence logged.', evidenceIds: ['ev_1'], uncertainty: 'low' }],
    aiHypotheses: [{ statement: 'Possible layering.', evidenceIds: ['ev_1'], uncertainty: 'high' }],
    unresolvedQuestions: ['Obtain telecom CDR records.'],
    uncertaintyNote: 'Preliminary only.',
  });
  assert.equal(valid.success, true);

  const invalid = aiAnalysisResponseSchema.safeParse({
    summaryEn: 'Missing required fields',
    verifiedFacts: 'not-an-array',
  });
  assert.equal(invalid.success, false);
});

test('URL safety and ID sanitization block unsafe inputs', () => {
  assert.equal(isSafeHttpUrl('https://example.com/path'), true);
  assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.equal(defangUrl('https://phish.example.com/pay'), 'hxxps://phish[.]example[.]com/pay');
  assert.equal(sanitizeId('../../etc/passwd'), '_etc_passwd');
});
