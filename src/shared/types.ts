export type OfficerRole = 'investigator' | 'analyst' | 'reviewer';

export type CaseCategory =
  | 'upi_phishing'
  | 'job_scam'
  | 'account_takeover'
  | 'investment_fraud'
  | 'sim_swap'
  | 'other';

export type CaseStatus = 'intake' | 'analyzing' | 'review' | 'closed';

export type ComplaintLanguage = 'en' | 'ta' | 'mixed';

export type PipelineStage =
  | 'none'
  | 'extract'
  | 'normalize'
  | 'correlate'
  | 'verify'
  | 'report';

export type EvidenceSourceType =
  | 'pasted_text'
  | 'txt_upload'
  | 'csv_upload'
  | 'pdf_upload'
  | 'bank_statement'
  | 'chat_log';

export type IntegrityStatus = 'verified' | 'pending' | 'mismatch';

export type EntityType =
  | 'phone'
  | 'email'
  | 'url'
  | 'transaction'
  | 'date'
  | 'amount'
  | 'account'
  | 'person_alias';

export type EntityStatus = 'verified' | 'extracted' | 'flagged';

export type FindingKind = 'missing_evidence' | 'contradiction' | 'transaction_hop';

export type FindingSeverity = 'high' | 'medium' | 'low';

export interface UserProfile {
  uid: string;
  displayName: string;
  role: OfficerRole;
  badgeId: string;
  unitName: string;
  updatedAt: string;
}

export interface InvestigationCase {
  caseId: string;
  ownerId: string;
  caseNumber: string;
  title: string;
  category: CaseCategory;
  status: CaseStatus;
  summaryEn: string;
  summaryTa: string;
  complaintLanguage: ComplaintLanguage;
  isDemo: boolean;
  evidenceCount: number;
  entityCount: number;
  missingEvidenceCount: number;
  contradictionCount: number;
  totalDisputedAmountInr: number;
  lastPipelineStage: PipelineStage;
  createdAt: string;
  updatedAt: string;
}

export interface EvidenceItem {
  evidenceId: string;
  caseId: string;
  ownerId: string;
  label: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  sourceType: EvidenceSourceType;
  integrityStatus: IntegrityStatus;
  extractedText: string;
  uploadedBy: string;
  eventDate: string;
  createdAt: string;
  updatedAt: string;
}

export interface ExtractedEntity {
  entityId: string;
  caseId: string;
  ownerId: string;
  type: EntityType;
  rawValue: string;
  normalizedValue: string;
  sourceEvidenceId: string;
  contextSnippet: string;
  status: EntityStatus;
  eventTimestamp: string;
  amountInr: number;
  createdAt: string;
}

export interface InvestigationFinding {
  findingId: string;
  caseId: string;
  ownerId: string;
  kind: FindingKind;
  title: string;
  description: string;
  severity: FindingSeverity;
  resolved: boolean;
  primaryEvidenceId: string;
  secondaryEvidenceId: string;
  fromAccount: string;
  toAccount: string;
  amountInr: number;
  referenceId: string;
  eventDate: string;
  createdAt: string;
  updatedAt: string;
}

export interface ReportClaim {
  claimId: string;
  category: 'verified_fact' | 'ai_hypothesis' | 'unresolved_question';
  statement: string;
  evidenceIds: string[];
  uncertainty: 'low' | 'medium' | 'high';
  rationale: string;
}

export interface CaseReport {
  reportId: string;
  caseId: string;
  ownerId: string;
  title: string;
  summaryEn: string;
  summaryTa: string;
  verifiedFactsText: string;
  aiHypothesesText: string;
  unresolvedQuestionsText: string;
  citationsCount: number;
  uncertaintyNote: string;
  generatedBy: 'gemini_server' | 'deterministic_template';
  createdAt: string;
}

export interface AuditEvent {
  eventId: string;
  caseId: string;
  ownerId: string;
  actorId: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
  createdAt: string;
}

export interface TimelineEntry {
  id: string;
  timestamp: string;
  sortKey: number;
  kind: 'evidence' | 'entity' | 'transaction' | 'contradiction';
  title: string;
  detail: string;
  evidenceIds: string[];
  severity?: FindingSeverity;
}

export type ChronologicalFilterType = 'all' | 'evidence' | 'transaction';
export type ChronologicalSortOrder = 'asc' | 'desc';

export interface ChronologicalEvent {
  id: string;
  kind: 'evidence' | 'transaction';
  dateGroupKey: string; // YYYY-MM-DD or 'undated'
  displayDate: string; // e.g. '08 Dec 2026' or 'Date not available'
  displayTime: string; // e.g. '14:35' or ''
  sortKey: number;
  title: string;
  subtitle: string;
  sourceEvidenceId: string;
  searchBlob: string;
  evidenceDetail?: {
    evidenceId: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sourceType: EvidenceSourceType;
    integrityStatus: IntegrityStatus;
    sha256Hash: string;
    extractedTextSnippet: string;
    isTruncated: boolean;
  };
  transactionDetail?: {
    findingId: string;
    referenceId: string;
    fromAccount: string;
    toAccount: string;
    amountInr: number;
    severity: FindingSeverity;
    description: string;
    isDuplicateRef: boolean;
  };
}

export interface ChronologicalDateGroup {
  dateKey: string;
  displayDate: string;
  isUndated: boolean;
  events: ChronologicalEvent[];
  totalAmountInr: number;
}

export interface ChronologicalTimelineResult {
  groups: ChronologicalDateGroup[];
  visibleCount: number;
  totalEvidenceCount: number;
  totalTransactionCount: number;
  totalAmountInr: number;
  dateSpanLabel: string;
}

export interface GraphNodeData {
  id: string;
  label: string;
  type: 'case' | 'evidence' | EntityType | 'account';
  sourceEvidenceId?: string;
  detail: string;
  flagged?: boolean;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  label: string;
  kind: 'contains' | 'extracted_from' | 'transfer' | 'correlates';
  amountInr?: number;
  evidenceId?: string;
  relationBasis?: string;
}

export interface ContradictionSourceRef {
  evidenceId: string;
  label: string;
  fileName: string;
  eventDate: string;
  excerpt: string;
}

export interface ContradictionComparison {
  findingId: string;
  conflictType: 'amount_mismatch' | 'date_conflict' | 'duplicate_transaction' | 'phone_divergence' | 'other';
  title: string;
  description: string;
  severity: FindingSeverity;
  primarySource: ContradictionSourceRef | null;
  secondarySource: ContradictionSourceRef | null;
  resolutionHint: string;
}

export interface ReportClaimAuditItem {
  line: string;
  citedEvidenceIds: string[];
  invalidEvidenceIds: string[];
  isGrounded: boolean;
}

export interface ReportCitationAudit {
  totalClaims: number;
  groundedClaims: number;
  ungroundedClaims: number;
  invalidCitationIds: string[];
  items: ReportClaimAuditItem[];
}

export interface TransactionFlowSummary {
  hops: InvestigationFinding[];
  totalTransferredInr: number;
  highestClaimedAmountInr: number;
  arithmeticDeltaInr: number;
  duplicateRefs: string[];
  hasMismatch: boolean;
  uniqueAccounts: string[];
}

export interface CopilotCitation {
  evidenceId: string;
  supportExplanation: string;
}

export interface CopilotFactItem {
  statement: string;
  citations: CopilotCitation[];
  uncertainty: 'low' | 'medium' | 'high';
}

export interface CopilotStructuredAnswer {
  language: ComplaintLanguage;
  insufficientEvidence: boolean;
  directAnswer: string;
  facts: CopilotFactItem[];
  inferences: string[];
  unansweredQuestions: string[];
  recommendedNextRecords: string[];
  groundingNote: string;
  removedCitationIds: string[];
  downgradedClaimCount: number;
}

export interface CopilotMessage {
  messageId: string;
  caseId: string;
  ownerId: string;
  role: 'investigator' | 'copilot';
  queryText: string;
  language: ComplaintLanguage;
  mode: 'gemini_server' | 'deterministic_lookup' | 'user';
  answer?: CopilotStructuredAnswer;
  createdAt: string;
}

export interface FullCaseBundle {
  caseRecord: InvestigationCase;
  evidence: EvidenceItem[];
  entities: ExtractedEntity[];
  findings: InvestigationFinding[];
  reports: CaseReport[];
  auditEvents: AuditEvent[];
  copilotMessages?: CopilotMessage[];
}
