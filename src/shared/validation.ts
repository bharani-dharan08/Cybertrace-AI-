import { z } from 'zod';

/**
 * Validation constants mirrored verbatim from firebase-blueprint.json
 * to maintain strict validation synchronicity between UI, server API, and Firestore rules.
 */
export const ID_PATTERN = /^[a-zA-Z0-9_\-]+$/;
export const CASE_NUMBER_PATTERN = /^[A-Z0-9\-/]+$/;
export const SHA256_PATTERN = /^[a-f0-9]{64}$/;

export const LIMITS = {
  idMax: 128,
  caseNumberMin: 3,
  caseNumberMax: 40,
  titleMin: 3,
  titleMax: 160,
  summaryMax: 4000,
  labelMax: 160,
  fileNameMax: 180,
  mimeTypeMax: 100,
  sizeBytesMax: 20_000_000,
  extractedTextMax: 12_000,
  entityValueMax: 240,
  snippetMax: 260,
  findingTitleMax: 200,
  findingDescMax: 1500,
  reportFactsMax: 6000,
  reportHypothesesMax: 4000,
  reportQuestionsMax: 4000,
  uncertaintyMax: 1000,
  auditDetailsMax: 400,
  amountMax: 10_000_000_000,
} as const;

export const caseCategorySchema = z.enum([
  'upi_phishing',
  'job_scam',
  'account_takeover',
  'investment_fraud',
  'sim_swap',
  'other',
]);

export const caseStatusSchema = z.enum(['intake', 'analyzing', 'review', 'closed']);

export const officerRoleSchema = z.enum(['investigator', 'analyst', 'reviewer']);

export const createCaseInputSchema = z.object({
  caseNumber: z
    .string()
    .trim()
    .min(LIMITS.caseNumberMin, 'Case number must be at least 3 characters')
    .max(LIMITS.caseNumberMax, 'Case number is too long')
    .regex(CASE_NUMBER_PATTERN, 'Use uppercase letters, digits, hyphens, or slashes only'),
  title: z
    .string()
    .trim()
    .min(LIMITS.titleMin, 'Title must be at least 3 characters')
    .max(LIMITS.titleMax, 'Title cannot exceed 160 characters'),
  category: caseCategorySchema,
  complaintText: z
    .string()
    .trim()
    .min(10, 'Provide at least 10 characters of synthetic complaint text')
    .max(LIMITS.extractedTextMax, 'Complaint text exceeds 12,000 characters'),
  eventDate: z.string().trim().max(40).optional().default(''),
});

export const addEvidenceInputSchema = z.object({
  label: z.string().trim().min(2).max(LIMITS.labelMax),
  fileName: z.string().trim().min(1).max(LIMITS.fileNameMax),
  sourceType: z.enum([
    'pasted_text',
    'txt_upload',
    'csv_upload',
    'pdf_upload',
    'bank_statement',
    'chat_log',
  ]),
  contentText: z.string().trim().min(1, 'Evidence text cannot be empty').max(LIMITS.extractedTextMax),
  eventDate: z.string().trim().max(40).optional().default(''),
});

export const aiAnalysisRequestSchema = z.object({
  caseTitle: z.string().min(1).max(LIMITS.titleMax),
  caseCategory: caseCategorySchema,
  stage: z.enum(['summarize', 'correlate', 'report', 'full_pipeline']),
  evidence: z
    .array(
      z.object({
        evidenceId: z.string().regex(ID_PATTERN).max(LIMITS.idMax),
        label: z.string().max(LIMITS.labelMax),
        text: z.string().max(LIMITS.extractedTextMax),
        eventDate: z.string().max(40).optional().default(''),
      })
    )
    .min(1)
    .max(20),
  entities: z
    .array(
      z.object({
        type: z.string().max(32),
        normalizedValue: z.string().max(LIMITS.entityValueMax),
        sourceEvidenceId: z.string().max(LIMITS.idMax),
      })
    )
    .max(120)
    .optional()
    .default([]),
  findings: z
    .array(
      z.object({
        kind: z.string().max(40),
        title: z.string().max(LIMITS.findingTitleMax),
        primaryEvidenceId: z.string().max(LIMITS.idMax).optional().default(''),
        secondaryEvidenceId: z.string().max(LIMITS.idMax).optional().default(''),
      })
    )
    .max(60)
    .optional()
    .default([]),
});

export const aiClaimSchema = z.object({
  statement: z.string().min(3).max(600),
  evidenceIds: z.array(z.string().max(LIMITS.idMax)).max(10),
  uncertainty: z.enum(['low', 'medium', 'high']),
});

export const aiAnalysisResponseSchema = z.object({
  summaryEn: z.string().min(1).max(LIMITS.summaryMax),
  summaryTa: z.string().min(1).max(LIMITS.summaryMax),
  verifiedFacts: z.array(aiClaimSchema).max(20),
  aiHypotheses: z.array(aiClaimSchema).max(12),
  unresolvedQuestions: z.array(z.string().min(3).max(400)).max(15),
  suggestedMissingEvidence: z
    .array(
      z.object({
        title: z.string().min(3).max(LIMITS.findingTitleMax),
        reason: z.string().min(3).max(600),
        severity: z.enum(['high', 'medium', 'low']),
      })
    )
    .max(10)
    .optional()
    .default([]),
  uncertaintyNote: z.string().max(LIMITS.uncertaintyMax),
});

export type AiAnalysisResponse = z.infer<typeof aiAnalysisResponseSchema>;

export function sanitizeId(input: string, prefix = 'id'): string {
  const cleaned = input.replace(/[^a-zA-Z0-9_\-]/g, '_').replace(/_+/g, '_').slice(0, 96);
  return cleaned.length > 0 ? cleaned : `${prefix}_${Date.now()}`;
}

export function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function defangUrl(rawUrl: string): string {
  return rawUrl
    .replace(/^https?:\/\//i, (m) => m.toLowerCase().replace('http', 'hxxp'))
    .replace(/\./g, '[.]');
}

export function clampText(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
}
