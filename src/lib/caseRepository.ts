import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import {
  AuditEvent,
  CaseReport,
  CopilotMessage,
  CopilotStructuredAnswer,
  EvidenceItem,
  ExtractedEntity,
  FullCaseBundle,
  InvestigationCase,
  InvestigationFinding,
  OfficerRole,
  UserProfile,
} from '../shared/types';
import { clampText, sanitizeId } from '../shared/validation';
import { db, handleFirestoreError, OperationType } from './firebase';

function toIsoString(value: unknown): string {
  if (value instanceof Timestamp) {
    return value.toDate().toISOString();
  }
  if (typeof value === 'string' && value.length > 0) {
    return value;
  }
  return new Date().toISOString();
}

export async function upsertUserProfile(params: {
  uid: string;
  displayName: string;
  email: string;
  role?: OfficerRole;
  badgeId?: string;
  unitName?: string;
}): Promise<UserProfile> {
  const userRef = doc(db, 'users', params.uid);
  const privateRef = doc(db, 'users', params.uid, 'private', 'info');

  try {
    const existingSnap = await getDoc(userRef);
    const existingData = existingSnap.exists() ? existingSnap.data() : null;

    const profilePayload = {
      uid: params.uid,
      displayName: clampText(params.displayName || 'Officer', 100),
      role: (params.role ?? existingData?.role ?? 'investigator') as OfficerRole,
      badgeId: clampText(params.badgeId ?? existingData?.badgeId ?? 'TN-CYB-DEMO', 32),
      unitName: clampText(params.unitName ?? existingData?.unitName ?? 'Cyber Crime Wing (Sandbox)', 80),
      updatedAt: serverTimestamp(),
    };

    await setDoc(userRef, profilePayload);

    if (params.email) {
      await setDoc(privateRef, {
        uid: params.uid,
        email: clampText(params.email, 200),
        updatedAt: serverTimestamp(),
      });
    }

    return {
      ...profilePayload,
      updatedAt: new Date().toISOString(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `users/${params.uid}`);
  }
}

export async function listUserCases(uid: string): Promise<InvestigationCase[]> {
  const path = 'cases';
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          ...(data as Omit<InvestigationCase, 'createdAt' | 'updatedAt'>),
          createdAt: toIsoString(data.createdAt),
          updatedAt: toIsoString(data.updatedAt),
        } as InvestigationCase;
      })
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function loadFullCaseBundle(uid: string, caseId: string): Promise<FullCaseBundle | null> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    const caseSnap = await getDoc(doc(db, 'cases', safeCaseId));
    if (!caseSnap.exists()) return null;
    const rawCase = caseSnap.data();
    const caseRecord: InvestigationCase = {
      ...(rawCase as Omit<InvestigationCase, 'createdAt' | 'updatedAt'>),
      createdAt: toIsoString(rawCase.createdAt),
      updatedAt: toIsoString(rawCase.updatedAt),
    };

    const [evSnap, entSnap, findSnap, repSnap, auditSnap, copilotSnap] = await Promise.all([
      getDocs(query(collection(db, 'cases', safeCaseId, 'evidence'), where('ownerId', '==', uid), limit(100))),
      getDocs(query(collection(db, 'cases', safeCaseId, 'entities'), where('ownerId', '==', uid), limit(300))),
      getDocs(query(collection(db, 'cases', safeCaseId, 'findings'), where('ownerId', '==', uid), limit(200))),
      getDocs(query(collection(db, 'cases', safeCaseId, 'reports'), where('ownerId', '==', uid), limit(30))),
      getDocs(query(collection(db, 'cases', safeCaseId, 'auditEvents'), where('ownerId', '==', uid), limit(200))),
      getDocs(query(collection(db, 'cases', safeCaseId, 'copilotMessages'), where('ownerId', '==', uid), limit(100))),
    ]);

    const copilotMessages: CopilotMessage[] = copilotSnap.docs
      .map((d) => {
        const data = d.data();
        let parsedAnswer: CopilotStructuredAnswer | undefined;
        if (typeof data.answerJson === 'string' && data.answerJson.trim().startsWith('{')) {
          try {
            parsedAnswer = JSON.parse(data.answerJson) as CopilotStructuredAnswer;
          } catch {
            parsedAnswer = undefined;
          }
        }
        return {
          messageId: String(data.messageId || d.id),
          caseId: String(data.caseId || safeCaseId),
          ownerId: String(data.ownerId || uid),
          role: data.role === 'investigator' ? 'investigator' : 'copilot',
          queryText: String(data.queryText || ''),
          language: data.language === 'ta' || data.language === 'mixed' ? data.language : 'en',
          mode:
            data.mode === 'gemini_server' || data.mode === 'deterministic_lookup'
              ? data.mode
              : 'user',
          answer: parsedAnswer,
          createdAt: toIsoString(data.createdAt),
        } as CopilotMessage;
      })
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));

    return {
      caseRecord,
      evidence: evSnap.docs
        .map((d) => ({
          ...(d.data() as Omit<EvidenceItem, 'createdAt' | 'updatedAt'>),
          createdAt: toIsoString(d.data().createdAt),
          updatedAt: toIsoString(d.data().updatedAt),
        }))
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
      entities: entSnap.docs.map((d) => ({
        ...(d.data() as Omit<ExtractedEntity, 'createdAt'>),
        createdAt: toIsoString(d.data().createdAt),
      })),
      findings: findSnap.docs.map((d) => ({
        ...(d.data() as Omit<InvestigationFinding, 'createdAt' | 'updatedAt'>),
        createdAt: toIsoString(d.data().createdAt),
        updatedAt: toIsoString(d.data().updatedAt),
      })),
      reports: repSnap.docs
        .map((d) => ({
          ...(d.data() as Omit<CaseReport, 'createdAt'>),
          createdAt: toIsoString(d.data().createdAt),
        }))
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      auditEvents: auditSnap.docs
        .map((d) => ({
          ...(d.data() as Omit<AuditEvent, 'createdAt'>),
          createdAt: toIsoString(d.data().createdAt),
        }))
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      copilotMessages,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, `cases/${safeCaseId}`);
  }
}

export async function saveFullCaseBundle(uid: string, bundle: FullCaseBundle): Promise<void> {
  const c = bundle.caseRecord;
  const safeCaseId = sanitizeId(c.caseId, 'case');
  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'cases', safeCaseId), {
      caseId: safeCaseId,
      ownerId: uid,
      caseNumber: c.caseNumber,
      title: clampText(c.title, 160),
      category: c.category,
      status: c.status,
      summaryEn: clampText(c.summaryEn, 4000),
      summaryTa: clampText(c.summaryTa, 4000),
      complaintLanguage: c.complaintLanguage,
      isDemo: c.isDemo,
      evidenceCount: c.evidenceCount,
      entityCount: c.entityCount,
      missingEvidenceCount: c.missingEvidenceCount,
      contradictionCount: c.contradictionCount,
      totalDisputedAmountInr: c.totalDisputedAmountInr,
      lastPipelineStage: c.lastPipelineStage,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    for (const ev of bundle.evidence) {
      const evId = sanitizeId(ev.evidenceId, 'ev');
      batch.set(doc(db, 'cases', safeCaseId, 'evidence', evId), {
        ...ev,
        evidenceId: evId,
        caseId: safeCaseId,
        ownerId: uid,
        uploadedBy: uid,
        label: clampText(ev.label, 160),
        fileName: clampText(ev.fileName, 180),
        extractedText: clampText(ev.extractedText, 12000),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    for (const ent of bundle.entities.slice(0, 120)) {
      const entId = sanitizeId(ent.entityId, 'ent');
      batch.set(doc(db, 'cases', safeCaseId, 'entities', entId), {
        ...ent,
        entityId: entId,
        caseId: safeCaseId,
        ownerId: uid,
        rawValue: clampText(ent.rawValue, 240),
        normalizedValue: clampText(ent.normalizedValue, 240),
        contextSnippet: clampText(ent.contextSnippet, 260),
        createdAt: serverTimestamp(),
      });
    }

    for (const f of bundle.findings.slice(0, 80)) {
      const fId = sanitizeId(f.findingId, 'fnd');
      batch.set(doc(db, 'cases', safeCaseId, 'findings', fId), {
        ...f,
        findingId: fId,
        caseId: safeCaseId,
        ownerId: uid,
        title: clampText(f.title, 200),
        description: clampText(f.description, 1500),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    for (const rep of bundle.reports.slice(0, 5)) {
      const rId = sanitizeId(rep.reportId, 'rep');
      batch.set(doc(db, 'cases', safeCaseId, 'reports', rId), {
        ...rep,
        reportId: rId,
        caseId: safeCaseId,
        ownerId: uid,
        title: clampText(rep.title, 200),
        summaryEn: clampText(rep.summaryEn, 4000),
        summaryTa: clampText(rep.summaryTa, 4000),
        verifiedFactsText: clampText(rep.verifiedFactsText, 6000),
        aiHypothesesText: clampText(rep.aiHypothesesText, 4000),
        unresolvedQuestionsText: clampText(rep.unresolvedQuestionsText, 4000),
        uncertaintyNote: clampText(rep.uncertaintyNote, 1000),
        createdAt: serverTimestamp(),
      });
    }

    for (const evt of bundle.auditEvents.slice(0, 40)) {
      const evtId = sanitizeId(evt.eventId, 'evt');
      batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', evtId), {
        ...evt,
        eventId: evtId,
        caseId: safeCaseId,
        ownerId: uid,
        actorId: uid,
        details: clampText(evt.details, 400),
        createdAt: serverTimestamp(),
      });
    }

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `cases/${safeCaseId}`);
  }
}

function applyFindingsAndEntitiesDiff(
  batch: ReturnType<typeof writeBatch>,
  uid: string,
  safeCaseId: string,
  prevEntities: ExtractedEntity[],
  nextEntities: ExtractedEntity[],
  prevFindings: InvestigationFinding[],
  nextFindings: InvestigationFinding[]
) {
  const prevEntIds = new Set(prevEntities.map((e) => sanitizeId(e.entityId, 'ent')));
  const nextEntIds = new Set<string>();

  for (const ent of nextEntities.slice(0, 120)) {
    const entId = sanitizeId(ent.entityId, 'ent');
    nextEntIds.add(entId);
    if (!prevEntIds.has(entId)) {
      batch.set(doc(db, 'cases', safeCaseId, 'entities', entId), {
        ...ent,
        entityId: entId,
        caseId: safeCaseId,
        ownerId: uid,
        rawValue: clampText(ent.rawValue, 240),
        normalizedValue: clampText(ent.normalizedValue, 240),
        contextSnippet: clampText(ent.contextSnippet, 260),
        createdAt: serverTimestamp(),
      });
    }
  }

  for (const oldEntId of prevEntIds) {
    if (!nextEntIds.has(oldEntId)) {
      batch.delete(doc(db, 'cases', safeCaseId, 'entities', oldEntId));
    }
  }

  const prevFindingMap = new Map<string, InvestigationFinding>();
  for (const f of prevFindings) {
    prevFindingMap.set(sanitizeId(f.findingId, 'fnd'), f);
  }
  const nextFindingIds = new Set<string>();

  for (const f of nextFindings.slice(0, 80)) {
    const fId = sanitizeId(f.findingId, 'fnd');
    nextFindingIds.add(fId);
    const existing = prevFindingMap.get(fId);
    if (!existing) {
      batch.set(doc(db, 'cases', safeCaseId, 'findings', fId), {
        ...f,
        findingId: fId,
        caseId: safeCaseId,
        ownerId: uid,
        title: clampText(f.title, 200),
        description: clampText(f.description, 1500),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else if (
      existing.resolved !== f.resolved ||
      existing.description !== f.description ||
      existing.severity !== f.severity
    ) {
      // Strictly obey firestore.rules findings update allowlist & preserve createdAt
      batch.update(doc(db, 'cases', safeCaseId, 'findings', fId), {
        resolved: f.resolved,
        description: clampText(f.description, 1500),
        severity: f.severity,
        updatedAt: serverTimestamp(),
      });
    }
  }

  for (const oldFId of prevFindingMap.keys()) {
    if (!nextFindingIds.has(oldFId)) {
      batch.delete(doc(db, 'cases', safeCaseId, 'findings', oldFId));
    }
  }
}

export async function persistEvidenceAndAudit(
  uid: string,
  caseId: string,
  ev: EvidenceItem,
  prevEntities: ExtractedEntity[],
  nextEntities: ExtractedEntity[],
  prevFindings: InvestigationFinding[],
  nextFindings: InvestigationFinding[],
  auditEvent: AuditEvent,
  caseUpdates: Partial<Pick<
    InvestigationCase,
    'status' | 'lastPipelineStage' | 'evidenceCount' | 'entityCount' | 'missingEvidenceCount' | 'contradictionCount' | 'totalDisputedAmountInr' | 'summaryEn' | 'summaryTa'
  >>
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    const batch = writeBatch(db);
    const evId = sanitizeId(ev.evidenceId, 'ev');
    batch.set(doc(db, 'cases', safeCaseId, 'evidence', evId), {
      ...ev,
      evidenceId: evId,
      caseId: safeCaseId,
      ownerId: uid,
      uploadedBy: uid,
      extractedText: clampText(ev.extractedText, 12000),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    applyFindingsAndEntitiesDiff(batch, uid, safeCaseId, prevEntities, nextEntities, prevFindings, nextFindings);

    const evtId = sanitizeId(auditEvent.eventId, 'evt');
    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', evtId), {
      ...auditEvent,
      eventId: evtId,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });

    batch.update(doc(db, 'cases', safeCaseId), {
      ...caseUpdates,
      updatedAt: serverTimestamp(),
    });

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `cases/${safeCaseId}/evidence`);
  }
}

export async function persistEvidenceVerification(
  uid: string,
  caseId: string,
  evidenceId: string,
  integrityStatus: EvidenceItem['integrityStatus'],
  isClosed: boolean,
  auditEvent: AuditEvent
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  const safeEvId = sanitizeId(evidenceId, 'ev');
  try {
    const batch = writeBatch(db);
    if (!isClosed) {
      batch.update(doc(db, 'cases', safeCaseId, 'evidence', safeEvId), {
        integrityStatus,
        updatedAt: serverTimestamp(),
      });
    }
    const evtId = sanitizeId(auditEvent.eventId, 'evt');
    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', evtId), {
      ...auditEvent,
      eventId: evtId,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `cases/${safeCaseId}/evidence/${safeEvId}`);
  }
}

export async function replaceEntitiesAndFindings(
  uid: string,
  caseId: string,
  prevEntities: ExtractedEntity[],
  nextEntities: ExtractedEntity[],
  prevFindings: InvestigationFinding[],
  nextFindings: InvestigationFinding[],
  auditEvent: AuditEvent,
  caseUpdates: Partial<Pick<
    InvestigationCase,
    'status' | 'lastPipelineStage' | 'entityCount' | 'missingEvidenceCount' | 'contradictionCount' | 'totalDisputedAmountInr'
  >>
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    const batch = writeBatch(db);
    applyFindingsAndEntitiesDiff(batch, uid, safeCaseId, prevEntities, nextEntities, prevFindings, nextFindings);

    const evtId = sanitizeId(auditEvent.eventId, 'evt');
    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', evtId), {
      ...auditEvent,
      eventId: evtId,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });

    batch.update(doc(db, 'cases', safeCaseId), {
      ...caseUpdates,
      updatedAt: serverTimestamp(),
    });

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `cases/${safeCaseId}/findings`);
  }
}

export async function toggleFindingResolved(
  uid: string,
  caseId: string,
  findingId: string,
  resolved: boolean,
  openMissingCount: number,
  auditEvent: AuditEvent
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  const safeFindingId = sanitizeId(findingId, 'fnd');
  try {
    const batch = writeBatch(db);
    batch.update(doc(db, 'cases', safeCaseId, 'findings', safeFindingId), {
      resolved,
      updatedAt: serverTimestamp(),
    });
    batch.update(doc(db, 'cases', safeCaseId), {
      missingEvidenceCount: openMissingCount,
      updatedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', sanitizeId(auditEvent.eventId, 'evt')), {
      ...auditEvent,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `cases/${safeCaseId}/findings/${safeFindingId}`);
  }
}

export async function persistReport(
  uid: string,
  caseId: string,
  report: CaseReport,
  auditEvent: AuditEvent,
  summaryUpdates?: { summaryEn: string; summaryTa: string }
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  const safeReportId = sanitizeId(report.reportId, 'rep');
  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'cases', safeCaseId, 'reports', safeReportId), {
      ...report,
      reportId: safeReportId,
      caseId: safeCaseId,
      ownerId: uid,
      title: clampText(report.title, 200),
      summaryEn: clampText(report.summaryEn, 4000),
      summaryTa: clampText(report.summaryTa, 4000),
      verifiedFactsText: clampText(report.verifiedFactsText, 6000),
      aiHypothesesText: clampText(report.aiHypothesesText, 4000),
      unresolvedQuestionsText: clampText(report.unresolvedQuestionsText, 4000),
      uncertaintyNote: clampText(report.uncertaintyNote, 1000),
      createdAt: serverTimestamp(),
    });
    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', sanitizeId(auditEvent.eventId, 'evt')), {
      ...auditEvent,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });
    batch.update(doc(db, 'cases', safeCaseId), {
      lastPipelineStage: 'report',
      status: 'review',
      ...(summaryUpdates
        ? {
            summaryEn: clampText(summaryUpdates.summaryEn, 4000),
            summaryTa: clampText(summaryUpdates.summaryTa, 4000),
          }
        : {}),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, `cases/${safeCaseId}/reports/${safeReportId}`);
  }
}

export async function persistCaseStatusUpdate(
  uid: string,
  caseId: string,
  status: InvestigationCase['status'],
  auditEvent: AuditEvent
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    const batch = writeBatch(db);
    batch.update(doc(db, 'cases', safeCaseId), {
      status,
      updatedAt: serverTimestamp(),
    });
    const evtId = sanitizeId(auditEvent.eventId, 'evt');
    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', evtId), {
      ...auditEvent,
      eventId: evtId,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `cases/${safeCaseId}`);
  }
}

export async function updateCaseStageAndStatus(
  caseId: string,
  updates: Partial<Pick<InvestigationCase, 'status' | 'lastPipelineStage' | 'evidenceCount' | 'entityCount' | 'missingEvidenceCount' | 'contradictionCount' | 'totalDisputedAmountInr' | 'summaryEn' | 'summaryTa'>>
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    await updateDoc(doc(db, 'cases', safeCaseId), {
      ...updates,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, `cases/${safeCaseId}`);
  }
}

export async function deleteCaseRecord(uid: string, caseId: string, isClosed: boolean): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    // Mutable subcollection deletes require parent case to still exist and be open.
    // auditEvents are intentionally immutable (allow delete: if false) in firestore.rules.
    if (!isClosed) {
      const subcollections = ['evidence', 'entities', 'findings', 'reports', 'copilotMessages'] as const;
      const snaps = await Promise.all(
        subcollections.map((name) =>
          getDocs(query(collection(db, 'cases', safeCaseId, name), where('ownerId', '==', uid), limit(100)))
        )
      );
      const batch = writeBatch(db);
      let pendingDeletes = 0;
      for (const snap of snaps) {
        for (const d of snap.docs) {
          batch.delete(d.ref);
          pendingDeletes += 1;
        }
      }
      if (pendingDeletes > 0) {
        await batch.commit();
      }
    }
    await deleteDoc(doc(db, 'cases', safeCaseId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `cases/${safeCaseId}`);
  }
}

export async function persistCopilotExchange(
  uid: string,
  caseId: string,
  userMessage: CopilotMessage,
  assistantMessage: CopilotMessage,
  auditEvent: AuditEvent
): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    const batch = writeBatch(db);
    const userMsgId = sanitizeId(userMessage.messageId, 'msg');
    const asstMsgId = sanitizeId(assistantMessage.messageId, 'msg');
    const evtId = sanitizeId(auditEvent.eventId, 'evt');

    batch.set(doc(db, 'cases', safeCaseId, 'copilotMessages', userMsgId), {
      messageId: userMsgId,
      caseId: safeCaseId,
      ownerId: uid,
      role: 'investigator',
      queryText: clampText(userMessage.queryText, 1200),
      language: userMessage.language,
      mode: 'user',
      answerJson: '',
      createdAt: serverTimestamp(),
    });

    const answerJson = clampText(JSON.stringify(assistantMessage.answer ?? {}), 14000);
    batch.set(doc(db, 'cases', safeCaseId, 'copilotMessages', asstMsgId), {
      messageId: asstMsgId,
      caseId: safeCaseId,
      ownerId: uid,
      role: 'copilot',
      queryText: clampText(assistantMessage.queryText, 1200),
      language: assistantMessage.language,
      mode: assistantMessage.mode,
      answerJson,
      createdAt: serverTimestamp(),
    });

    batch.set(doc(db, 'cases', safeCaseId, 'auditEvents', evtId), {
      ...auditEvent,
      eventId: evtId,
      caseId: safeCaseId,
      ownerId: uid,
      actorId: uid,
      details: clampText(auditEvent.details, 400),
      createdAt: serverTimestamp(),
    });

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `cases/${safeCaseId}/copilotMessages`);
  }
}

export async function clearCopilotMessages(uid: string, caseId: string): Promise<void> {
  const safeCaseId = sanitizeId(caseId, 'case');
  try {
    const snap = await getDocs(
      query(collection(db, 'cases', safeCaseId, 'copilotMessages'), where('ownerId', '==', uid), limit(100))
    );
    if (snap.empty) return;
    const batch = writeBatch(db);
    for (const d of snap.docs) {
      batch.delete(d.ref);
    }
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `cases/${safeCaseId}/copilotMessages`);
  }
}
