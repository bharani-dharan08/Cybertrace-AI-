import { useCallback, useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut, type User } from 'firebase/auth';
import { LogOut, Plus, Shield } from 'lucide-react';
import {
  buildDeterministicReport,
  computeSha256Hex,
  detectContradictions,
  detectLanguage,
  evaluateMissingEvidence,
  extractEntitiesDeterministic,
  extractTransactionHopsFromText,
  reconstructTransactionFlows,
  validateAndGroundAiClaims,
} from './shared/forensics';
import { buildDemoCaseBundles } from './shared/demoCases';
import {
  answerCopilotDeterministic,
  buildReportFromCopilotAnswer,
  resolveCopilotLanguage,
  type CopilotLanguagePreference,
} from './shared/copilot';
import {
  AuditEvent,
  CaseCategory,
  CaseReport,
  CopilotMessage,
  CopilotStructuredAnswer,
  EvidenceItem,
  FullCaseBundle,
  InvestigationCase,
  OfficerRole,
  PipelineStage,
} from './shared/types';
import { clampText, sanitizeId, type AiAnalysisResponse } from './shared/validation';
import { auth, googleProvider, testConnection } from './lib/firebase';
import {
  clearCopilotMessages,
  deleteCaseRecord,
  listUserCases,
  loadFullCaseBundle,
  persistCaseStatusUpdate,
  persistCopilotExchange,
  persistEvidenceAndAudit,
  persistEvidenceVerification,
  persistReport,
  replaceEntitiesAndFindings,
  saveFullCaseBundle,
  toggleFindingResolved,
  upsertUserProfile,
} from './lib/caseRepository';
import { AuthGate } from './components/AuthGate';
import { DashboardView } from './components/DashboardView';
import { CaseWorkspace, type WorkspaceTab } from './components/CaseWorkspace';
import { NewCaseModal } from './components/NewCaseModal';
import { JudgeDemoModal } from './components/JudgeDemoModal';

const DEMO_STORAGE_KEY = 'cybertrace_demo_bundles_v3';
const DEMO_ROLE_STORAGE_KEY = 'cybertrace_demo_role_v1';

function readDemoBundlesFromStorage(): FullCaseBundle[] | null {
  try {
    const raw = window.localStorage.getItem(DEMO_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length === 0) return null;
    return parsed as FullCaseBundle[];
  } catch {
    return null;
  }
}

function writeDemoBundlesToStorage(bundles: FullCaseBundle[]) {
  try {
    window.localStorage.setItem(DEMO_STORAGE_KEY, JSON.stringify(bundles));
  } catch {
    // Ignore storage quota errors in restricted iframe sandboxes
  }
}

export default function App() {
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [isDemoMode, setIsDemoMode] = useState(false);
  const [role, setRole] = useState<OfficerRole>('investigator');
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [offlineBanner, setOfflineBanner] = useState<string | null>(null);

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [demoBundles, setDemoBundles] = useState<FullCaseBundle[]>([]);
  const [activeCaseId, setActiveCaseId] = useState<string | null>(null);
  const [activeCloudBundle, setActiveCloudBundle] = useState<FullCaseBundle | null>(null);
  const [dataLoading, setDataLoading] = useState(false);
  const [globalError, setGlobalError] = useState<string | null>(null);
  const [showNewCaseModal, setShowNewCaseModal] = useState(false);
  const [showJudgeGuide, setShowJudgeGuide] = useState(false);
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [demoNotice, setDemoNotice] = useState<string | null>(null);
  const [workspaceNav, setWorkspaceNav] = useState<{ tab: WorkspaceTab; nonce: number }>({
    tab: 'overview',
    nonce: 0,
  });

  // Check backend capability (without exposing any keys) and Firestore connectivity
  useEffect(() => {
    fetch('/api/health')
      .then((r) => r.json())
      .then((d) => setGeminiConfigured(Boolean(d?.geminiConfigured)))
      .catch(() => setGeminiConfigured(false));

    testConnection().then((res) => {
      if (res.offline && res.message) setOfflineBanner(res.message);
    });
  }, []);

  const enterDemoMode = useCallback(async () => {
    setGlobalError(null);
    setDataLoading(true);
    try {
      let bundles = readDemoBundlesFromStorage();
      if (!bundles) {
        bundles = await buildDemoCaseBundles('demo_officer');
        writeDemoBundlesToStorage(bundles);
      }
      setDemoBundles(bundles);
      setCases(bundles.map((b) => b.caseRecord));
      try {
        const storedRole = window.localStorage.getItem(DEMO_ROLE_STORAGE_KEY);
        if (storedRole === 'investigator' || storedRole === 'analyst' || storedRole === 'reviewer') {
          setRole(storedRole);
        }
      } catch {
        // Ignore restricted storage
      }
      setIsDemoMode(true);
      setActiveCaseId(null);
    } finally {
      setDataLoading(false);
    }
  }, []);

  // Support ?autostart=1 or ?demo=1 query parameter to launch straight into demo workspace
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('autostart') === '1' || params.get('demo') === '1') {
      void enterDemoMode();
    }
  }, [enterDemoMode]);

  // Firebase Auth readiness gate
  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      setAuthReady(true);
      if (nextUser) {
        setIsDemoMode(false);
        setDataLoading(true);
        setGlobalError(null);
        try {
          const profile = await upsertUserProfile({
            uid: nextUser.uid,
            displayName: nextUser.displayName || 'Officer',
            email: nextUser.email || '',
          });
          setRole(profile.role);
          const list = await listUserCases(nextUser.uid);
          setCases(list);
        } catch (err) {
          setGlobalError(err instanceof Error ? err.message : 'Unable to load cases from Cloud Firestore.');
        } finally {
          setDataLoading(false);
        }
      }
    });
    return unsub;
  }, []);

  const handleGoogleSignIn = async () => {
    setAuthError(null);
    setAuthLoading(true);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Google Sign-In failed.';
      setAuthError(msg.includes('popup-closed') ? 'Sign-in popup was closed before completing.' : msg);
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSignOut = async () => {
    setActiveCaseId(null);
    setActiveCloudBundle(null);
    setCases([]);
    if (user) {
      await signOut(auth);
    }
    setIsDemoMode(false);
  };

  const updateDemoBundles = useCallback((updater: (prev: FullCaseBundle[]) => FullCaseBundle[]) => {
    setDemoBundles((prev) => {
      const next = updater(prev);
      writeDemoBundlesToStorage(next);
      setCases(next.map((b) => b.caseRecord));
      return next;
    });
  }, []);

  const handleRoleChange = async (nextRole: OfficerRole) => {
    setRole(nextRole);
    if (isDemoMode) {
      try {
        window.localStorage.setItem(DEMO_ROLE_STORAGE_KEY, nextRole);
      } catch {
        // Ignore restricted storage
      }
      return;
    }
    if (user) {
      try {
        await upsertUserProfile({
          uid: user.uid,
          displayName: user.displayName || 'Officer',
          email: user.email || '',
          role: nextRole,
        });
      } catch (err) {
        setGlobalError(err instanceof Error ? err.message : 'Unable to save persona role preference.');
      }
    }
  };

  const handleResetDemoWorkspace = useCallback(async () => {
    setDataLoading(true);
    setGlobalError(null);
    try {
      const freshBundles = await buildDemoCaseBundles('demo_officer');
      writeDemoBundlesToStorage(freshBundles);
      try {
        window.localStorage.setItem(DEMO_ROLE_STORAGE_KEY, 'investigator');
      } catch {
        // Ignore restricted storage
      }
      setRole('investigator');
      setDemoBundles(freshBundles);
      setCases(freshBundles.map((b) => b.caseRecord));
      setActiveCaseId(null);
      setWorkspaceNav((prev) => ({ tab: 'overview', nonce: prev.nonce + 1 }));
      setConfirmResetOpen(false);
      setDemoNotice('Demo workspace restored to its clean deterministic baseline (4 synthetic cases, Investigator role).');
    } finally {
      setDataLoading(false);
    }
  }, []);

  const handleJumpToShowcase = useCallback(async (tab: WorkspaceTab) => {
    let targetBundles = demoBundles;
    if (isDemoMode) {
      if (!targetBundles.some((b) => b.caseRecord.caseId === 'demo_case_showcase')) {
        targetBundles = await buildDemoCaseBundles('demo_officer');
        writeDemoBundlesToStorage(targetBundles);
        setDemoBundles(targetBundles);
        setCases(targetBundles.map((b) => b.caseRecord));
      }
      setActiveCaseId('demo_case_showcase');
      setWorkspaceNav((prev) => ({ tab, nonce: prev.nonce + 1 }));
      setDemoNotice(null);
      return;
    }
    if (user) {
      const existing = cases.find((c) => c.caseId === 'demo_case_showcase');
      if (!existing) {
        await handleSeedDemoCases();
      }
      await handleSelectCase('demo_case_showcase');
      setWorkspaceNav((prev) => ({ tab, nonce: prev.nonce + 1 }));
    }
  }, [cases, demoBundles, isDemoMode, user]);

  const handleSeedDemoCases = async () => {
    if (isDemoMode) {
      await handleResetDemoWorkspace();
      return;
    }
    if (!user) return;
    setDataLoading(true);
    setGlobalError(null);
    try {
      const freshBundles = await buildDemoCaseBundles(user.uid);
      for (const b of freshBundles) {
        await saveFullCaseBundle(user.uid, b);
      }
      const list = await listUserCases(user.uid);
      setCases(list);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Failed to load synthetic cases into Firestore.');
    } finally {
      setDataLoading(false);
    }
  };

  const activeBundle = useMemo<FullCaseBundle | null>(() => {
    if (!activeCaseId) return null;
    if (isDemoMode) {
      return demoBundles.find((b) => b.caseRecord.caseId === activeCaseId) ?? null;
    }
    return activeCloudBundle;
  }, [activeCaseId, isDemoMode, demoBundles, activeCloudBundle]);

  const handleSelectCase = async (caseId: string) => {
    setGlobalError(null);
    setDemoNotice(null);
    setWorkspaceNav((prev) => ({ tab: 'overview', nonce: prev.nonce + 1 }));
    setActiveCaseId(caseId);
    if (!isDemoMode && user) {
      setDataLoading(true);
      try {
        const bundle = await loadFullCaseBundle(user.uid, caseId);
        if (!bundle) {
          setGlobalError('Case record not found or access denied.');
          setActiveCaseId(null);
        } else {
          setActiveCloudBundle(bundle);
        }
      } catch (err) {
        setGlobalError(err instanceof Error ? err.message : 'Unable to open case from Cloud Firestore.');
        setActiveCaseId(null);
      } finally {
        setDataLoading(false);
      }
    }
  };

  const handleCreateCase = async (payload: {
    caseNumber: string;
    title: string;
    category: CaseCategory;
    complaintText: string;
    fileName: string;
    sourceType: 'pasted_text' | 'txt_upload' | 'csv_upload' | 'pdf_upload';
    eventDate: string;
    rawFileSha256?: string;
    sizeBytes?: number;
  }) => {
    const ownerId = isDemoMode ? 'demo_officer' : user?.uid;
    if (!ownerId) throw new Error('Authentication required to create a cloud case.');

    const nowIso = new Date().toISOString();
    const caseId = sanitizeId(`case_${Date.now()}_${payload.caseNumber.slice(-5)}`, 'case');
    const evId = sanitizeId(`ev_${Date.now()}_intake`, 'ev');
    const storedText = clampText(payload.complaintText, 12000);
    const sha256Hash = await computeSha256Hex(storedText);

    const evidenceItem: EvidenceItem = {
      evidenceId: evId,
      caseId,
      ownerId,
      label: `Initial Intake — ${payload.fileName}`,
      fileName: payload.fileName,
      mimeType:
        payload.sourceType === 'pdf_upload'
          ? 'application/pdf'
          : payload.sourceType === 'csv_upload'
            ? 'text/csv'
            : 'text/plain',
      sizeBytes: payload.sizeBytes ?? new TextEncoder().encode(storedText).byteLength,
      sha256Hash,
      sourceType: payload.sourceType,
      integrityStatus: 'verified',
      extractedText: storedText,
      uploadedBy: ownerId,
      eventDate: payload.eventDate || nowIso.slice(0, 10),
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    const entities = extractEntitiesDeterministic({
      caseId,
      ownerId,
      evidenceId: evId,
      text: evidenceItem.extractedText,
      fallbackDate: evidenceItem.eventDate,
      nowIso,
    });
    const hops = extractTransactionHopsFromText({
      caseId,
      ownerId,
      evidenceId: evId,
      text: evidenceItem.extractedText,
      fallbackDate: evidenceItem.eventDate,
      nowIso,
    });
    const missing = evaluateMissingEvidence({
      caseId,
      ownerId,
      category: payload.category,
      evidence: [evidenceItem],
      entities,
      hops,
      nowIso,
    });
    const contradictions = detectContradictions({
      caseId,
      ownerId,
      evidence: [evidenceItem],
      entities,
      hops,
      nowIso,
    });
    const findings = [...hops, ...missing, ...contradictions];
    const txSummary = reconstructTransactionFlows(entities, findings);

    const caseRecord: InvestigationCase = {
      caseId,
      ownerId,
      caseNumber: payload.caseNumber,
      title: payload.title,
      category: payload.category,
      status: 'intake',
      summaryEn: `Initial intake logged for ${payload.caseNumber}. Extracted ${entities.length} indicator(s) and flagged ${missing.length} missing-evidence item(s). Run Gemini Analysis or Template Report for bilingual summaries.`,
      summaryTa: `வழக்கு ${payload.caseNumber} ஆரம்பப் பதிவு முடிந்தது. ${entities.length} குறியீடுகள் பிரித்தெடுக்கப்பட்டன; ${missing.length} விடுபட்ட சான்றுகள் குறிக்கப்பட்டன.`,
      complaintLanguage: detectLanguage(payload.complaintText),
      isDemo: isDemoMode,
      evidenceCount: 1,
      entityCount: entities.length,
      missingEvidenceCount: missing.length,
      contradictionCount: contradictions.length,
      totalDisputedAmountInr:
        txSummary.totalTransferredInr > 0 ? txSummary.totalTransferredInr : txSummary.highestClaimedAmountInr,
      lastPipelineStage: 'normalize',
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    const auditEvent: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_create`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: 'CASE_CREATED',
      targetType: 'case',
      targetId: caseId,
      details: `Created case ${payload.caseNumber} · text SHA-256 ${sha256Hash.slice(0, 16)}…${payload.rawFileSha256 ? ` (raw file ${payload.rawFileSha256.slice(0, 12)}…)` : ''}`,
      createdAt: nowIso,
    };

    const bundle: FullCaseBundle = {
      caseRecord,
      evidence: [evidenceItem],
      entities,
      findings,
      reports: [],
      auditEvents: [auditEvent],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) => [bundle, ...prev]);
      setActiveCaseId(caseId);
    } else if (user) {
      await saveFullCaseBundle(user.uid, bundle);
      setCases((prev) => [caseRecord, ...prev]);
      setActiveCloudBundle(bundle);
      setActiveCaseId(caseId);
    }
  };

  const handleDeleteCase = async (caseId: string) => {
    setGlobalError(null);
    if (isDemoMode) {
      updateDemoBundles((prev) => prev.filter((b) => b.caseRecord.caseId !== caseId));
      if (activeCaseId === caseId) setActiveCaseId(null);
      return;
    }
    if (!user) return;
    try {
      const target = cases.find((c) => c.caseId === caseId);
      await deleteCaseRecord(user.uid, caseId, target?.status === 'closed');
      setCases((prev) => prev.filter((c) => c.caseId !== caseId));
      if (activeCaseId === caseId) {
        setActiveCaseId(null);
        setActiveCloudBundle(null);
      }
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Unable to delete case from Cloud Firestore.');
    }
  };

  const handleAddEvidence = async (payload: {
    label: string;
    fileName: string;
    sourceType: EvidenceItem['sourceType'];
    contentText: string;
    eventDate: string;
    rawFileSha256?: string;
    sizeBytes?: number;
  }) => {
    if (!activeBundle) return;
    const ownerId = activeBundle.caseRecord.ownerId;
    const caseId = activeBundle.caseRecord.caseId;
    const nowIso = new Date().toISOString();
    const evId = sanitizeId(`ev_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`, 'ev');
    const storedText = clampText(payload.contentText, 12000);
    const sha256Hash = await computeSha256Hex(storedText);

    const newEv: EvidenceItem = {
      evidenceId: evId,
      caseId,
      ownerId,
      label: payload.label,
      fileName: payload.fileName,
      mimeType:
        payload.sourceType === 'pdf_upload'
          ? 'application/pdf'
          : payload.sourceType === 'csv_upload'
            ? 'text/csv'
            : 'text/plain',
      sizeBytes: payload.sizeBytes ?? new TextEncoder().encode(storedText).byteLength,
      sha256Hash,
      sourceType: payload.sourceType,
      integrityStatus: 'verified',
      extractedText: storedText,
      uploadedBy: ownerId,
      eventDate: payload.eventDate || nowIso.slice(0, 10),
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    const newEntities = extractEntitiesDeterministic({
      caseId,
      ownerId,
      evidenceId: evId,
      text: newEv.extractedText,
      fallbackDate: newEv.eventDate,
      nowIso,
    });
    const newHops = extractTransactionHopsFromText({
      caseId,
      ownerId,
      evidenceId: evId,
      text: newEv.extractedText,
      fallbackDate: newEv.eventDate,
      nowIso,
    });

    const combinedEvidence = [...activeBundle.evidence, newEv];
    const combinedEntities = [...activeBundle.entities, ...newEntities];
    const allHops = [
      ...activeBundle.findings.filter((f) => f.kind === 'transaction_hop'),
      ...newHops,
    ];
    const priorResolvedIds = new Set(
      activeBundle.findings.filter((f) => f.kind === 'missing_evidence' && f.resolved).map((f) => f.findingId)
    );
    const refreshedMissing = evaluateMissingEvidence({
      caseId,
      ownerId,
      category: activeBundle.caseRecord.category,
      evidence: combinedEvidence,
      entities: combinedEntities,
      hops: allHops,
      nowIso,
    }).map((f) => (priorResolvedIds.has(f.findingId) ? { ...f, resolved: true } : f));
    const refreshedContradictions = detectContradictions({
      caseId,
      ownerId,
      evidence: combinedEvidence,
      entities: combinedEntities,
      hops: allHops,
      nowIso,
    });
    const combinedFindings = [...allHops, ...refreshedMissing, ...refreshedContradictions];
    const openMissingCount = refreshedMissing.filter((m) => !m.resolved).length;
    const txSummary = reconstructTransactionFlows(combinedEntities, combinedFindings);

    const auditEvent: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_ev`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: 'EVIDENCE_ADDED',
      targetType: 'evidence',
      targetId: evId,
      details: `Vaulted "${payload.label}" (${payload.fileName}) · SHA-256 ${sha256Hash.slice(0, 16)}…${payload.rawFileSha256 ? ` (raw ${payload.rawFileSha256.slice(0, 12)}…)` : ''}`,
      createdAt: nowIso,
    };

    const caseUpdates = {
      status: 'analyzing' as const,
      lastPipelineStage: 'verify' as const,
      evidenceCount: combinedEvidence.length,
      entityCount: combinedEntities.length,
      missingEvidenceCount: openMissingCount,
      contradictionCount: refreshedContradictions.length,
      totalDisputedAmountInr:
        txSummary.totalTransferredInr > 0 ? txSummary.totalTransferredInr : txSummary.highestClaimedAmountInr,
    };

    const nextBundle: FullCaseBundle = {
      ...activeBundle,
      caseRecord: { ...activeBundle.caseRecord, ...caseUpdates, updatedAt: nowIso },
      evidence: combinedEvidence,
      entities: combinedEntities,
      findings: combinedFindings,
      auditEvents: [auditEvent, ...activeBundle.auditEvents],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      await persistEvidenceAndAudit(
        user.uid,
        caseId,
        newEv,
        activeBundle.entities,
        combinedEntities,
        activeBundle.findings,
        combinedFindings,
        auditEvent,
        caseUpdates
      );
      setActiveCloudBundle(nextBundle);
      setCases((prev) => prev.map((c) => (c.caseId === caseId ? nextBundle.caseRecord : c)));
    }
  };

  const handleVerifyEvidenceHash = async (ev: EvidenceItem) => {
    const localHash = await computeSha256Hex(ev.extractedText);
    let computedHash = localHash;
    let matches = localHash === ev.sha256Hash;
    try {
      const resp = await fetch('/api/evidence/verify-hash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contentText: ev.extractedText, expectedHash: ev.sha256Hash }),
      });
      if (resp.ok) {
        const data = await resp.json();
        computedHash = data.computedHash || localHash;
        matches = Boolean(data.matches);
      }
    } catch {
      // Offline fallback uses Web Crypto computed local hash directly
    }

    const nowIso = new Date().toISOString();
    const nextStatus: EvidenceItem['integrityStatus'] = matches ? 'verified' : 'mismatch';
    const evt: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_ver`, 'evt'),
      caseId: ev.caseId,
      ownerId: ev.ownerId,
      actorId: ev.ownerId,
      action: matches ? 'SHA256_VERIFIED' : 'SHA256_MISMATCH',
      targetType: 'evidence',
      targetId: ev.evidenceId,
      details: `${matches ? 'Matched' : 'Mismatch on'} ${ev.fileName} (${computedHash.slice(0, 16)}…).`,
      createdAt: nowIso,
    };

    if (activeBundle) {
      const isClosed = activeBundle.caseRecord.status === 'closed';
      const nextEvidence = activeBundle.evidence.map((item) =>
        item.evidenceId === ev.evidenceId && !isClosed
          ? { ...item, integrityStatus: nextStatus, updatedAt: nowIso }
          : item
      );
      const nextBundle: FullCaseBundle = {
        ...activeBundle,
        evidence: nextEvidence,
        auditEvents: [evt, ...activeBundle.auditEvents],
      };
      if (isDemoMode) {
        updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === ev.caseId ? nextBundle : b)));
      } else if (user) {
        try {
          await persistEvidenceVerification(user.uid, ev.caseId, ev.evidenceId, nextStatus, isClosed, evt);
          setActiveCloudBundle(nextBundle);
        } catch (err) {
          setGlobalError(err instanceof Error ? err.message : 'Unable to persist hash verification audit event.');
        }
      }
    }
    return { matches, computedHash };
  };

  const handleToggleFinding = async (findingId: string, resolved: boolean) => {
    if (!activeBundle) return;
    setGlobalError(null);
    const nowIso = new Date().toISOString();
    const evt: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_chk`, 'evt'),
      caseId: activeBundle.caseRecord.caseId,
      ownerId: activeBundle.caseRecord.ownerId,
      actorId: activeBundle.caseRecord.ownerId,
      action: resolved ? 'CHECKLIST_RESOLVED' : 'CHECKLIST_REOPENED',
      targetType: 'finding',
      targetId: findingId,
      details: `Marked finding ${findingId} as ${resolved ? 'resolved' : 'open'}.`,
      createdAt: nowIso,
    };

    const nextFindings = activeBundle.findings.map((f) =>
      f.findingId === findingId ? { ...f, resolved, updatedAt: nowIso } : f
    );
    const openMissingCount = nextFindings.filter((f) => f.kind === 'missing_evidence' && !f.resolved).length;
    const nextCase = { ...activeBundle.caseRecord, missingEvidenceCount: openMissingCount, updatedAt: nowIso };
    const nextBundle: FullCaseBundle = {
      ...activeBundle,
      caseRecord: nextCase,
      findings: nextFindings,
      auditEvents: [evt, ...activeBundle.auditEvents],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) =>
        prev.map((b) => (b.caseRecord.caseId === activeBundle.caseRecord.caseId ? nextBundle : b))
      );
    } else if (user) {
      try {
        await toggleFindingResolved(
          user.uid,
          activeBundle.caseRecord.caseId,
          findingId,
          resolved,
          openMissingCount,
          evt
        );
        setActiveCloudBundle(nextBundle);
        setCases((prev) => prev.map((c) => (c.caseId === nextCase.caseId ? nextCase : c)));
      } catch (err) {
        setGlobalError(err instanceof Error ? err.message : 'Unable to update checklist item in Firestore.');
      }
    }
  };

  const handleRunPipelineStage = async (stage: PipelineStage) => {
    if (!activeBundle) return;
    const nowIso = new Date().toISOString();
    const caseId = activeBundle.caseRecord.caseId;
    const ownerId = activeBundle.caseRecord.ownerId;

    const entities = activeBundle.evidence.flatMap((ev) =>
      extractEntitiesDeterministic({
        caseId,
        ownerId,
        evidenceId: ev.evidenceId,
        text: ev.extractedText,
        fallbackDate: ev.eventDate,
        nowIso,
      })
    );
    const hops = activeBundle.evidence.flatMap((ev) =>
      extractTransactionHopsFromText({
        caseId,
        ownerId,
        evidenceId: ev.evidenceId,
        text: ev.extractedText,
        fallbackDate: ev.eventDate,
        nowIso,
      })
    );
    const priorResolvedIds = new Set(
      activeBundle.findings.filter((f) => f.kind === 'missing_evidence' && f.resolved).map((f) => f.findingId)
    );
    const missing = evaluateMissingEvidence({
      caseId,
      ownerId,
      category: activeBundle.caseRecord.category,
      evidence: activeBundle.evidence,
      entities,
      hops,
      nowIso,
    }).map((f) => (priorResolvedIds.has(f.findingId) ? { ...f, resolved: true } : f));
    const contradictions = detectContradictions({
      caseId,
      ownerId,
      evidence: activeBundle.evidence,
      entities,
      hops,
      nowIso,
    });
    const combinedFindings = [...hops, ...missing, ...contradictions];
    const openMissingCount = missing.filter((m) => !m.resolved).length;
    const txSummary = reconstructTransactionFlows(entities, combinedFindings);

    const updates = {
      lastPipelineStage: stage,
      status: stage === 'report' ? ('review' as const) : ('analyzing' as const),
      entityCount: entities.length,
      missingEvidenceCount: openMissingCount,
      contradictionCount: contradictions.length,
      totalDisputedAmountInr:
        txSummary.totalTransferredInr > 0 ? txSummary.totalTransferredInr : txSummary.highestClaimedAmountInr,
    };

    const evt: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_pipe`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: 'PIPELINE_RUN',
      targetType: 'case',
      targetId: caseId,
      details: `Ran pipeline stage "${stage}" (${entities.length} entities, ${openMissingCount} open missing, ${contradictions.length} conflicts).`,
      createdAt: nowIso,
    };

    const nextBundle: FullCaseBundle = {
      ...activeBundle,
      caseRecord: { ...activeBundle.caseRecord, ...updates, updatedAt: nowIso },
      entities,
      findings: combinedFindings,
      auditEvents: [evt, ...activeBundle.auditEvents],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      await replaceEntitiesAndFindings(
        user.uid,
        caseId,
        activeBundle.entities,
        entities,
        activeBundle.findings,
        combinedFindings,
        evt,
        updates
      );
      setActiveCloudBundle(nextBundle);
      setCases((prev) => prev.map((c) => (c.caseId === caseId ? nextBundle.caseRecord : c)));
    }
  };

  const handleGenerateReport = async (
    mode: 'gemini' | 'deterministic'
  ): Promise<{ error?: string; report?: CaseReport }> => {
    if (!activeBundle) return { error: 'No active case selected.' };
    const caseId = activeBundle.caseRecord.caseId;
    const ownerId = activeBundle.caseRecord.ownerId;
    const nowIso = new Date().toISOString();

    let report: CaseReport;

    if (mode === 'deterministic') {
      report = buildDeterministicReport({
        caseRecord: activeBundle.caseRecord,
        evidence: activeBundle.evidence,
        entities: activeBundle.entities,
        findings: activeBundle.findings,
        nowIso,
      });
    } else {
      const resp = await fetch('/api/ai/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          caseTitle: activeBundle.caseRecord.title,
          caseCategory: activeBundle.caseRecord.category,
          stage: 'full_pipeline',
          evidence: activeBundle.evidence.map((ev) => ({
            evidenceId: ev.evidenceId,
            label: ev.label,
            text: ev.extractedText,
            eventDate: ev.eventDate,
          })),
          entities: activeBundle.entities.map((e) => ({
            type: e.type,
            normalizedValue: e.normalizedValue,
            sourceEvidenceId: e.sourceEvidenceId,
          })),
          findings: activeBundle.findings.map((f) => ({
            kind: f.kind,
            title: f.title,
            primaryEvidenceId: f.primaryEvidenceId,
            secondaryEvidenceId: f.secondaryEvidenceId,
          })),
        }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        return {
          error: `${json?.error || 'Server-side Gemini analysis failed.'} You can still run "Template Report" for deterministic citation output.`,
        };
      }

      const allowedIds = new Set(activeBundle.evidence.map((ev) => ev.evidenceId));
      const { grounded: aiData } = validateAndGroundAiClaims(
        json.data as AiAnalysisResponse,
        allowedIds
      );
      const factsText = aiData.verifiedFacts
        .map(
          (f, i) =>
            `${i + 1}. [EV:${f.evidenceIds.join(', ')}] ${f.statement} (uncertainty: ${f.uncertainty})`
        )
        .join('\n');
      const hypoText = aiData.aiHypotheses
        .map(
          (h, i) =>
            `${i + 1}. [EV:${h.evidenceIds.join(', ') || 'none'}] ${h.statement} (uncertainty: ${h.uncertainty})`
        )
        .join('\n');
      const openText = [
        ...aiData.unresolvedQuestions.map((q, i) => `${i + 1}. ${q}`),
        ...(aiData.suggestedMissingEvidence || []).map(
          (m) => `• AI-Suggested Request (${m.severity}): ${m.title} — ${m.reason}`
        ),
      ].join('\n');

      report = {
        reportId: sanitizeId(`rep_${caseId}_${Date.now()}`, 'rep'),
        caseId,
        ownerId,
        title: `Gemini Evidence-Grounded Report — ${activeBundle.caseRecord.caseNumber}`,
        summaryEn: clampText(aiData.summaryEn, 3900),
        summaryTa: clampText(aiData.summaryTa, 3900),
        verifiedFactsText: clampText(factsText || 'Not available — no AI factual claims had valid evidence citations.', 5900),
        aiHypothesesText: clampText(hypoText || 'Not available', 3900),
        unresolvedQuestionsText: clampText(openText || 'Not available', 3900),
        citationsCount: aiData.verifiedFacts.reduce((sum, f) => sum + f.evidenceIds.length, 0),
        uncertaintyNote: clampText(aiData.uncertaintyNote, 980),
        generatedBy: 'gemini_server',
        createdAt: nowIso,
      };
    }

    const evt: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_rep`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: mode === 'gemini' ? 'REPORT_GENERATED_GEMINI' : 'REPORT_GENERATED_TEMPLATE',
      targetType: 'report',
      targetId: report.reportId,
      details: `Generated ${report.generatedBy} report with ${report.citationsCount} evidence citation(s).`,
      createdAt: nowIso,
    };

    const nextBundle: FullCaseBundle = {
      ...activeBundle,
      caseRecord: {
        ...activeBundle.caseRecord,
        summaryEn: report.summaryEn,
        summaryTa: report.summaryTa,
        lastPipelineStage: 'report',
        status: 'review',
        updatedAt: nowIso,
      },
      reports: [report, ...activeBundle.reports],
      auditEvents: [evt, ...activeBundle.auditEvents],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      await persistReport(user.uid, caseId, report, evt, {
        summaryEn: report.summaryEn,
        summaryTa: report.summaryTa,
      });
      setActiveCloudBundle(nextBundle);
      setCases((prev) => prev.map((c) => (c.caseId === caseId ? nextBundle.caseRecord : c)));
    }

    return { report };
  };

  const handleUpdateStatus = async (status: InvestigationCase['status']) => {
    if (!activeBundle) return;
    setGlobalError(null);
    const caseId = activeBundle.caseRecord.caseId;
    const ownerId = activeBundle.caseRecord.ownerId;
    const prevStatus = activeBundle.caseRecord.status;
    if (prevStatus === status) return;
    const nowIso = new Date().toISOString();
    const evt: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_sts`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: 'STATUS_UPDATED',
      targetType: 'case',
      targetId: caseId,
      details: `Updated case status from "${prevStatus}" to "${status}".`,
      createdAt: nowIso,
    };
    const nextCase = { ...activeBundle.caseRecord, status, updatedAt: nowIso };
    const nextBundle = {
      ...activeBundle,
      caseRecord: nextCase,
      auditEvents: [evt, ...activeBundle.auditEvents],
    };
    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      try {
        await persistCaseStatusUpdate(user.uid, caseId, status, evt);
        setActiveCloudBundle(nextBundle);
        setCases((prev) => prev.map((c) => (c.caseId === caseId ? nextCase : c)));
      } catch (err) {
        setGlobalError(err instanceof Error ? err.message : 'Unable to update case status in Firestore.');
      }
    }
  };

  const handleAskCopilot = async (
    question: string,
    mode: 'gemini' | 'deterministic',
    preferredLanguage: CopilotLanguagePreference
  ): Promise<{ error?: string; code?: string }> => {
    if (!activeBundle) return { error: 'No active case selected.' };
    const caseId = activeBundle.caseRecord.caseId;
    const ownerId = activeBundle.caseRecord.ownerId;
    const nowIso = new Date().toISOString();
    const queryLanguage = resolveCopilotLanguage(question, preferredLanguage);
    const existingHistory = activeBundle.copilotMessages ?? [];

    let answer: CopilotStructuredAnswer;
    let resolvedMode: 'gemini_server' | 'deterministic_lookup' = 'deterministic_lookup';

    if (mode === 'deterministic') {
      answer = answerCopilotDeterministic(activeBundle, question, preferredLanguage);
    } else {
      const resp = await fetch('/api/ai/copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          caseId,
          caseNumber: activeBundle.caseRecord.caseNumber,
          caseTitle: activeBundle.caseRecord.title,
          caseCategory: activeBundle.caseRecord.category,
          question,
          preferredLanguage,
          evidence: activeBundle.evidence.map((ev) => ({
            evidenceId: ev.evidenceId,
            caseId: ev.caseId,
            label: ev.label,
            fileName: ev.fileName,
            integrityStatus: ev.integrityStatus,
            eventDate: ev.eventDate,
            text: ev.extractedText,
          })),
          entities: activeBundle.entities.map((e) => ({
            type: e.type,
            normalizedValue: e.normalizedValue,
            sourceEvidenceId: e.sourceEvidenceId,
            eventTimestamp: e.eventTimestamp,
          })),
          findings: activeBundle.findings.map((f) => ({
            findingId: f.findingId,
            kind: f.kind,
            title: f.title,
            description: f.description,
            severity: f.severity,
            resolved: f.resolved,
            primaryEvidenceId: f.primaryEvidenceId,
            secondaryEvidenceId: f.secondaryEvidenceId,
            fromAccount: f.fromAccount,
            toAccount: f.toAccount,
            amountInr: f.amountInr,
            referenceId: f.referenceId,
            eventDate: f.eventDate,
          })),
          conversationHistory: existingHistory.slice(-6).map((m) => ({
            role: m.role,
            text:
              m.role === 'investigator'
                ? clampText(m.queryText, 600)
                : clampText(m.answer?.directAnswer || '', 600),
          })),
        }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        return {
          error: json?.error || 'Server-side Gemini Copilot query failed.',
          code: json?.code,
        };
      }
      answer = json.answer as CopilotStructuredAnswer;
      resolvedMode = 'gemini_server';
    }

    const nonce = Math.random().toString(36).slice(2, 6);
    const userMessage: CopilotMessage = {
      messageId: sanitizeId(`msg_${Date.now()}_u_${nonce}`, 'msg'),
      caseId,
      ownerId,
      role: 'investigator',
      queryText: clampText(question, 1200),
      language: queryLanguage,
      mode: 'user',
      createdAt: nowIso,
    };
    const asstIso = new Date(Date.now() + 1).toISOString();
    const assistantMessage: CopilotMessage = {
      messageId: sanitizeId(`msg_${Date.now()}_c_${nonce}`, 'msg'),
      caseId,
      ownerId,
      role: 'copilot',
      queryText: clampText(question, 1200),
      language: answer.language,
      mode: resolvedMode,
      answer,
      createdAt: asstIso,
    };

    const citationCount = answer.facts.reduce((sum, f) => sum + f.citations.length, 0);
    const auditEvent: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_cop_${nonce}`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: resolvedMode === 'gemini_server' ? 'COPILOT_QUERY_GEMINI' : 'COPILOT_QUERY_DETERMINISTIC',
      targetType: 'case',
      targetId: caseId,
      details: `Copilot answered (${answer.language}, ${citationCount} citations${answer.insufficientEvidence ? ', insufficient evidence' : ''}).`,
      createdAt: asstIso,
    };

    const nextBundle: FullCaseBundle = {
      ...activeBundle,
      copilotMessages: [...existingHistory, userMessage, assistantMessage],
      auditEvents: [auditEvent, ...activeBundle.auditEvents],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      try {
        await persistCopilotExchange(user.uid, caseId, userMessage, assistantMessage, auditEvent);
        setActiveCloudBundle(nextBundle);
      } catch (err) {
        return {
          error: err instanceof Error ? err.message : 'Unable to save Copilot conversation to Cloud Firestore.',
        };
      }
    }
    return {};
  };

  const handleSaveCopilotReport = async (
    question: string,
    message: CopilotMessage
  ): Promise<{ error?: string; report?: CaseReport }> => {
    if (!activeBundle || !message.answer) return { error: 'No Copilot response selected.' };
    if (role === 'reviewer' || activeBundle.caseRecord.status === 'closed') {
      return { error: 'Only open cases edited by Investigator or Analyst can save reports.' };
    }
    const caseId = activeBundle.caseRecord.caseId;
    const ownerId = activeBundle.caseRecord.ownerId;
    const nowIso = new Date().toISOString();
    const report = buildReportFromCopilotAnswer({
      bundle: activeBundle,
      question,
      answer: message.answer,
      mode: message.mode === 'gemini_server' ? 'gemini_server' : 'deterministic_lookup',
      nowIso,
    });
    const auditEvent: AuditEvent = {
      eventId: sanitizeId(`evt_${Date.now()}_crep`, 'evt'),
      caseId,
      ownerId,
      actorId: ownerId,
      action: 'REPORT_GENERATED_COPILOT',
      targetType: 'report',
      targetId: report.reportId,
      details: `Saved Copilot inquiry report (${report.citationsCount} evidence citation(s), ${message.answer.insufficientEvidence ? 'insufficient evidence flagged' : 'grounded'}).`,
      createdAt: nowIso,
    };
    const nextBundle: FullCaseBundle = {
      ...activeBundle,
      caseRecord: {
        ...activeBundle.caseRecord,
        lastPipelineStage: 'report',
        status: 'review',
        updatedAt: nowIso,
      },
      reports: [report, ...activeBundle.reports],
      auditEvents: [auditEvent, ...activeBundle.auditEvents],
    };

    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      try {
        await persistReport(user.uid, caseId, report, auditEvent);
        setActiveCloudBundle(nextBundle);
        setCases((prev) => prev.map((c) => (c.caseId === caseId ? nextBundle.caseRecord : c)));
      } catch (err) {
        return { error: err instanceof Error ? err.message : 'Unable to persist Copilot report in Firestore.' };
      }
    }
    return { report };
  };

  const handleClearCopilotHistory = async () => {
    if (!activeBundle) return;
    const caseId = activeBundle.caseRecord.caseId;
    const nextBundle: FullCaseBundle = { ...activeBundle, copilotMessages: [] };
    if (isDemoMode) {
      updateDemoBundles((prev) => prev.map((b) => (b.caseRecord.caseId === caseId ? nextBundle : b)));
    } else if (user) {
      try {
        await clearCopilotMessages(user.uid, caseId);
        setActiveCloudBundle(nextBundle);
      } catch (err) {
        setGlobalError(err instanceof Error ? err.message : 'Unable to clear Copilot history in Firestore.');
      }
    }
  };

  if (!authReady && !isDemoMode) {
    return (
      <div className="min-h-screen bg-[#070b14] text-slate-300 flex items-center justify-center text-sm">
        Initializing forensic workstation...
      </div>
    );
  }

  if (!user && !isDemoMode) {
    return (
      <AuthGate
        onGoogleSignIn={handleGoogleSignIn}
        onEnterDemo={enterDemoMode}
        authLoading={authLoading}
        authError={authError}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col">
      {/* Top Bar Contract: Brand wordmark — compact nav — 1 primary action */}
      <header className="sticky top-0 z-30 border-b border-[#1a263b] bg-[#090f1d]/95 backdrop-blur-sm px-4 sm:px-6 py-3">
        <div className="max-w-7xl mx-auto flex items-center justify-between gap-4 sm:gap-8">
          <button
            type="button"
            onClick={() => setActiveCaseId(null)}
            className="font-display text-base sm:text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0 cursor-pointer flex items-center gap-2"
          >
            <Shield className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            CYBERTRACE AI
          </button>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-300">
            <button
              type="button"
              onClick={() => setActiveCaseId(null)}
              className="hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Dashboard
            </button>
            <span className="text-xs text-slate-400 whitespace-nowrap">
              {isDemoMode ? 'Demo Mode (Synthetic Local)' : 'Cloud Firestore Sync'}
            </span>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setShowNewCaseModal(true)}
              disabled={role === 'reviewer'}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              New Case
            </button>
          </div>
        </div>
      </header>

      {/* Sub-toolbar: Workspace Mode, Persona Role Switcher, Account Sign-out */}
      <div className="border-b border-[#162133] bg-[#0b1220] px-4 sm:px-6 py-2">
        <div className="max-w-7xl mx-auto flex items-center justify-between gap-3 flex-wrap text-xs">
          <div className="text-slate-400">
            {isDemoMode ? (
              <span>
                Synthetic Demo Mode · Training records saved in browser storage
              </span>
            ) : (
              <span>
                Signed in as <span className="text-slate-200">{user?.displayName || 'Officer'}</span> · Cloud Firestore
              </span>
            )}
          </div>

          <div className="flex items-center gap-3">
            <label className="inline-flex items-center gap-1.5 text-slate-400">
              <span>Role:</span>
              <select
                value={role}
                onChange={(e) => void handleRoleChange(e.target.value as OfficerRole)}
                aria-label="Active officer persona role"
                className="bg-[#070b14] border border-[#223352] rounded px-2 py-1 text-xs text-slate-200 outline-none focus:border-cyan-400"
              >
                <option value="investigator">Lead Investigator</option>
                <option value="analyst">Forensic Analyst</option>
                <option value="reviewer">Reviewer (Read-Only)</option>
              </select>
            </label>

            {isDemoMode ? (
              <button
                type="button"
                onClick={handleSignOut}
                className="text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap cursor-pointer"
              >
                Exit Demo
              </button>
            ) : (
              <button
                type="button"
                onClick={handleSignOut}
                className="inline-flex items-center gap-1 text-slate-300 hover:text-white whitespace-nowrap cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                Sign out
              </button>
            )}
          </div>
        </div>
      </div>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 sm:py-8 space-y-5">
        {offlineBanner && (
          <div role="alert" className="text-xs bg-amber-950/40 border border-amber-500/30 text-amber-200 rounded-lg p-3">
            {offlineBanner}
          </div>
        )}
        {demoNotice && (
          <div role="status" className="text-xs bg-emerald-950/40 border border-emerald-500/30 text-emerald-200 rounded-lg p-3 flex items-center justify-between gap-3">
            <span>{demoNotice}</span>
            <button
              type="button"
              onClick={() => setDemoNotice(null)}
              className="text-emerald-300 hover:text-white cursor-pointer shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}
        {confirmResetOpen && (
          <div role="alertdialog" aria-label="Confirm demo workspace reset" className="text-xs bg-amber-950/50 border border-amber-500/40 text-amber-100 rounded-lg p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <span>Reset Demo Workspace to the clean deterministic baseline? This removes local demo edits, uploaded test files, and custom demo cases.</span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setConfirmResetOpen(false)}
                className="px-3 py-1.5 rounded bg-[#141f36] hover:bg-[#1c2c4a] text-slate-200 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleResetDemoWorkspace()}
                className="px-3 py-1.5 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold cursor-pointer"
              >
                Confirm Reset
              </button>
            </div>
          </div>
        )}
        {globalError && (
          <div role="alert" className="text-xs bg-rose-950/50 border border-rose-500/30 text-rose-200 rounded-lg p-3 break-words">
            {globalError}
          </div>
        )}

        {activeBundle ? (
          <CaseWorkspace
            key={`${activeBundle.caseRecord.caseId}_${workspaceNav.nonce}`}
            bundle={activeBundle}
            role={role}
            isDemoMode={isDemoMode}
            geminiConfigured={geminiConfigured}
            initialTab={workspaceNav.tab}
            onBack={() => setActiveCaseId(null)}
            onAddEvidence={handleAddEvidence}
            onVerifyEvidenceHash={handleVerifyEvidenceHash}
            onToggleFinding={handleToggleFinding}
            onRunPipelineStage={handleRunPipelineStage}
            onGenerateReport={handleGenerateReport}
            onAskCopilot={handleAskCopilot}
            onSaveCopilotReport={handleSaveCopilotReport}
            onClearCopilotHistory={handleClearCopilotHistory}
            onUpdateStatus={handleUpdateStatus}
          />
        ) : (
          <DashboardView
            cases={cases}
            isDemoMode={isDemoMode}
            loading={dataLoading}
            onSelectCase={handleSelectCase}
            onOpenNewCase={() => setShowNewCaseModal(true)}
            onSeedDemoCases={handleSeedDemoCases}
            onDeleteCase={handleDeleteCase}
            onOpenJudgeGuide={() => setShowJudgeGuide(true)}
            onResetDemo={isDemoMode ? () => setConfirmResetOpen(true) : undefined}
            canMutate={role !== 'reviewer'}
          />
        )}
      </main>

      <footer className="border-t border-[#162133] px-4 sm:px-6 py-4 text-xs text-slate-500">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>CYBERTRACE AI · Synthetic data prototype only · No real police systems connected</span>
          <span>TN Police Hackathon</span>
        </div>
      </footer>

      <NewCaseModal
        open={showNewCaseModal}
        onClose={() => setShowNewCaseModal(false)}
        onCreate={handleCreateCase}
      />

      <JudgeDemoModal
        open={showJudgeGuide}
        onClose={() => setShowJudgeGuide(false)}
        isDemoMode={isDemoMode}
        geminiConfigured={geminiConfigured}
        onJumpToShowcase={(tab) => void handleJumpToShowcase(tab)}
        onResetDemo={handleResetDemoWorkspace}
      />
    </div>
  );
}
