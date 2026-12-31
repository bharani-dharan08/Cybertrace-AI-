import {
  buildDeterministicReport,
  computeSha256Hex,
  detectContradictions,
  detectLanguage,
  evaluateMissingEvidence,
  extractEntitiesDeterministic,
  extractTransactionHopsFromText,
  reconstructTransactionFlows,
} from './forensics';
import { AuditEvent, EvidenceItem, FullCaseBundle, InvestigationCase, InvestigationFinding } from './types';

interface DemoSeedSpec {
  caseId: string;
  caseNumber: string;
  title: string;
  category: InvestigationCase['category'];
  status: InvestigationCase['status'];
  summaryEn: string;
  summaryTa: string;
  createdAt: string;
  evidence: Array<{
    evidenceId: string;
    label: string;
    fileName: string;
    mimeType: string;
    sourceType: EvidenceItem['sourceType'];
    eventDate: string;
    text: string;
  }>;
}

const DEMO_SPECS: DemoSeedSpec[] = [
  {
    caseId: 'demo_case_showcase',
    caseNumber: 'TN-CYB-2026-DEMO',
    title: 'Showcase: Utility-Bill Phishing & UPI Layering (Synthetic)',
    category: 'upi_phishing',
    status: 'review',
    createdAt: '2026-12-07T09:00:00.000Z',
    summaryEn:
      'Flagship synthetic hackathon case (fictional records only): Complainant received an SMS warning of utility disconnection on 2026-12-05, called +91-98400-00101, visited a lookalike demo URL, and reported an approximate loss of INR 90,000. The attached synthetic bank CSV ledger records three unique UPI transfers totaling INR 75,000 across 2026-12-05 and 2026-12-06 — producing exactly one genuine amount contradiction (INR 15,000 delta) alongside missing-evidence recommendations for CDR/CAF, WHOIS/DNS, and NCRP 1930 records.',
    summaryTa:
      'முதன்மை மாதிரிப் பயிற்சி வழக்கு (கற்பனைத் தரவு மட்டுமே): 2026-12-05 அன்று மின் இணைப்பு துண்டிக்கப்படும் என்ற குறுஞ்செய்தியைப் பெற்ற புகார்தாரர் +91-98400-00101 எண்ணைத் தொடர்பு கொண்டு, போலியான மாதிரி இணையதளத்தைப் பயன்படுத்தி INR 90,000 இழந்ததாகத் தெரிவித்தார். இணைக்கப்பட்ட வங்கிப் பதிவில் மூன்று UPI பரிமாற்றங்களின் கூட்டுத்தொகை INR 75,000 என உள்ளதால், ஒரு தெளிவான INR 15,000 தொகை முரண்பாடும், CDR/CAF மற்றும் 1930 பதிவுகளுக்கான பரிந்துரைகளும் உருவாக்கப்பட்டுள்ளன.',
    evidence: [
      {
        evidenceId: 'ev_demo_complaint',
        label: 'Bilingual Synthetic Complaint (Intake)',
        fileName: 'complaint_demo_en_ta.txt',
        mimeType: 'text/plain',
        sourceType: 'pasted_text',
        eventDate: '2026-12-05',
        text:
          'புகார் சுருக்கம் (Synthetic): 2026-12-05 அன்று மாலை மின் கட்டண நிலுவை என்ற போலியான SMS வந்தது. தொடர்பு எண் +91-98400-00101. Complainant opened https://tneb-pay-portal.demo.example/verify and emailed helpdesk@tneb-bill-demo.example. Alias: @eb_helpdesk_demo. Complainant verbally reported total loss Rs. 90,000. First transfer reference cited: UTR 900011223344.',
      },
      {
        evidenceId: 'ev_demo_ledger',
        label: 'Synthetic Bank UPI Statement (CSV)',
        fileName: 'bank_ledger_demo.csv',
        mimeType: 'text/csv',
        sourceType: 'csv_upload',
        eventDate: '2026-12-06',
        text: [
          'date,from,to,amount,reference',
          '2026-12-05 21:10,citizen.demo@oksbi,paydesk.demo@ybl,25000,900011223344',
          '2026-12-06 09:20,paydesk.demo@ybl,relay.node1@okaxis,30000,900011223355',
          '2026-12-06 10:05,relay.node1@okaxis,exit.wallet7@paytm,20000,900011223366',
        ].join('\n'),
      },
      {
        evidenceId: 'ev_demo_sms',
        label: 'Preserved Synthetic SMS & Call Excerpt',
        fileName: 'sms_log_demo.txt',
        mimeType: 'text/plain',
        sourceType: 'chat_log',
        eventDate: '2026-12-05',
        text:
          'SMS Sender: VM-DEMOEB-01 | Date: 2026-12-05 | Message: "Synthetic training alert: electricity bill update pending. Call +91-98400-00101 immediately. Demo link: https://tneb-pay-portal.demo.example/verify". Alias: @eb_helpdesk_demo.',
      },
    ],
  },
  {
    caseId: 'demo_case_041',
    caseNumber: 'TN-CYB-2026-041',
    title: 'UPI Electricity-Bill Phishing & Layered Mule Transfers',
    category: 'upi_phishing',
    status: 'review',
    createdAt: '2026-12-10T09:15:00.000Z',
    summaryEn:
      'Synthetic training case: Complainant received an SMS claiming imminent TANGEDCO electricity disconnection, contacted +91-98401-22310, opened a lookalike URL, and authorized three UPI transfers totaling INR 84,500 in the bank ledger while verbally reporting INR 95,000 loss. Pending telecom CDR, WHOIS snapshot, and verification of the INR 10,500 reporting delta.',
    summaryTa:
      'மாதிரிப் பயிற்சி வழக்கு: மின் இணைப்பு துண்டிக்கப்படும் என்ற போலியான குறுஞ்செய்தி மூலம் புகார்தாரர் +91-98401-22310 எண்ணைத் தொடர்பு கொண்டு, போலியான இணையதள இணைப்பைத் திறந்து பணம் இழந்துள்ளார். வங்கிப் பதிவில் INR 84,500 எனக் குறிப்பிடப்பட்டுள்ளது; ஆனால் புகாரில் INR 95,000 எனத் தெரிவிக்கப்பட்டுள்ளது. இந்த INR 10,500 வேறுபாடு மற்றும் தொலைத்தொடர்பு CDR பதிவுகள் சரிபார்க்கப்பட வேண்டியுள்ளது.',
    evidence: [
      {
        evidenceId: 'ev_041_complaint',
        label: 'Bilingual Complainant Intake Statement',
        fileName: 'complaint_041_ta_en.txt',
        mimeType: 'text/plain',
        sourceType: 'pasted_text',
        eventDate: '2026-12-08',
        text:
          'புகார் சுருக்கம்: 08/12/2026 அன்று இரவு மின் இணைப்பு துண்டிக்கப்படும் என்ற SMS வந்தது. தொடர்பு எண் +91 98401 22310. Complainant states he clicked https://tneb-bill-verify-demo.example/pay and entered a synthetic collect request from powerdesk.help@ybl. Email cited on portal: support@tneb-alerts-demo.example. Reported approximate loss Rs. 95,000. Reference mentioned verbally: UTR 634218904411.',
      },
      {
        evidenceId: 'ev_041_ledger',
        label: 'Synthetic Bank UPI Statement (CSV)',
        fileName: 'bank_ledger_041.csv',
        mimeType: 'text/csv',
        sourceType: 'csv_upload',
        eventDate: '2026-12-08',
        text: [
          'date,from,to,amount,reference',
          '2026-12-07 22:18,victim.demo@oksbi,powerdesk.help@ybl,24500,634218904411',
          '2026-12-08 09:42,powerdesk.help@ybl,mule.alpha@okaxis,35000,634218905522',
          '2026-12-08 10:15,mule.alpha@okaxis,wallet.node09@paytm,25000,634218906633',
        ].join('\n'),
      },
      {
        evidenceId: 'ev_041_sms',
        label: 'Preserved SMS & Call Excerpt',
        fileName: 'sms_excerpt_041.txt',
        mimeType: 'text/plain',
        sourceType: 'chat_log',
        eventDate: '2026-12-08',
        text:
          'SMS Sender: VM-EBALRT-DEMO | Message: "Your power bill update is pending. Call officer desk +91-98401-22310 or secondary line +91-90031-77812 immediately. Portal: https://tneb-bill-verify-demo.example/pay". Follow-up WhatsApp handle: @eb_verify_support.',
      },
    ],
  },
  {
    caseId: 'demo_case_042',
    caseNumber: 'TN-CYB-2026-042',
    title: 'Part-Time Online Task & Refund Deposit Scam',
    category: 'job_scam',
    status: 'analyzing',
    createdAt: '2026-12-12T11:30:00.000Z',
    summaryEn:
      'Synthetic training case: Victim was invited via messaging app to rate hotel listings for commissions and instructed to send prepaid task deposits across two UPI handles. Four transfers sum to INR 1,42,000 with one duplicated UTR reference in the uploaded spreadsheet excerpt. Full chat export and NCRP 1930 acknowledgement remain pending.',
    summaryTa:
      'மாதிரிப் பயிற்சி வழக்கு: பகுதிநேர இணைய வேலை வாய்ப்பு என்ற பெயரில் புகார்தாரரிடம் முன்வைப்புத் தொகை கோரப்பட்டது. பதிவேற்றப்பட்ட கணக்கு அறிக்கையில் INR 1,42,000 மதிப்புள்ள பரிமாற்றங்கள் உள்ளன; ஒரு UTR குறிப்பு எண் இருமுறை பதிவு செய்யப்பட்டுள்ளது. முழுமையான உரையாடல் நகல் மற்றும் 1930 புகார் எண் இணைக்கப்படவில்லை.',
    evidence: [
      {
        evidenceId: 'ev_042_intake',
        label: 'Task Scam Complaint Narrative',
        fileName: 'job_scam_042.txt',
        mimeType: 'text/plain',
        sourceType: 'pasted_text',
        eventDate: '2026-12-11',
        text:
          'On 11/12/2026 complainant reported a part-time hotel-rating offer from Handle: @hr_global_ratings_demo using phone +91-94440-18820 and email careers@global-ratings-demo.example. Victim was directed to https://task-portal-demo.example/login and asked to transfer deposits to taskdesk.in@okicici. Claimed total loss INR 1,28,000.',
      },
      {
        evidenceId: 'ev_042_transfers',
        label: 'Synthetic UPI Deposit Export (CSV)',
        fileName: 'upi_deposits_042.csv',
        mimeType: 'text/csv',
        sourceType: 'csv_upload',
        eventDate: '2026-12-11',
        text: [
          'date,from,to,amount,reference',
          '2026-12-11 11:05,complainant.042@okhdfcbank,taskdesk.in@okicici,14000,771204998811',
          '2026-12-11 12:20,complainant.042@okhdfcbank,taskdesk.in@okicici,32000,771204998811',
          '2026-12-11 14:40,taskdesk.in@okicici,merchant.hub22@ibl,48000,771204999922',
          '2026-12-11 16:05,merchant.hub22@ibl,bridge.acc88@ybl,48000,771205001133',
        ].join('\n'),
      },
    ],
  },
  {
    caseId: 'demo_case_043',
    caseNumber: 'TN-CYB-2026-043',
    title: 'SIM Swap & Corporate Email Account Takeover',
    category: 'sim_swap',
    status: 'intake',
    createdAt: '2026-12-14T08:00:00.000Z',
    summaryEn:
      'Synthetic training case: Small business owner lost mobile signal for 4 hours before unauthorized NEFT instructions were sent from a spoofed vendor domain. Early evidence includes incident intake notes and an email header snippet. Bank statement, NCRP acknowledgement, and telecom SIM-reissue KYC records are not yet available.',
    summaryTa:
      'மாதிரிப் பயிற்சி வழக்கு: சிறு தொழில் உரிமையாளரின் கைபேசி இணைப்பு 4 மணி நேரம் துண்டிக்கப்பட்ட பின்னர், போலியான மின்னஞ்சல் வழியாக வங்கிப் பரிமாற்றக் கோரிக்கை அனுப்பப்பட்டது. வங்கி அறிக்கை, 1930 புகார் எண் மற்றும் சிம் மாற்றுதல் KYC ஆவணங்கள் இன்னும் கிடைக்கவில்லை.',
    evidence: [
      {
        evidenceId: 'ev_043_incident',
        label: 'Incident Intake & Email Header Extract',
        fileName: 'sim_swap_043.txt',
        mimeType: 'text/plain',
        sourceType: 'txt_upload',
        eventDate: '2026-12-13',
        text:
          'Incident Date: 2026-12-13. Affected corporate mailbox: finance@southern-exports-demo.example. Spoofed reply-to address: accounts@southern-exprots-demo.example. Recovery OTP SMS diverted after loss of carrier signal on +91-98410-55091. Vendor received bogus wire request for Rs. 2,15,000 citing ACC-DEMO-77401 and ref NEFT99881234001. No bank CSV attached yet.',
      },
    ],
  },
];

export async function buildDemoCaseBundles(ownerId = 'demo_officer'): Promise<FullCaseBundle[]> {
  const bundles: FullCaseBundle[] = [];

  for (const spec of DEMO_SPECS) {
    const evidence: EvidenceItem[] = [];
    for (const evSpec of spec.evidence) {
      const sha256Hash = await computeSha256Hex(evSpec.text);
      evidence.push({
        evidenceId: evSpec.evidenceId,
        caseId: spec.caseId,
        ownerId,
        label: evSpec.label,
        fileName: evSpec.fileName,
        mimeType: evSpec.mimeType,
        sizeBytes: new TextEncoder().encode(evSpec.text).byteLength,
        sha256Hash,
        sourceType: evSpec.sourceType,
        integrityStatus: 'verified',
        extractedText: evSpec.text,
        uploadedBy: ownerId,
        eventDate: evSpec.eventDate,
        createdAt: spec.createdAt,
        updatedAt: spec.createdAt,
      });
    }

    const entities = evidence.flatMap((ev) =>
      extractEntitiesDeterministic({
        caseId: spec.caseId,
        ownerId,
        evidenceId: ev.evidenceId,
        text: ev.extractedText,
        fallbackDate: ev.eventDate,
        nowIso: spec.createdAt,
      })
    );

    const hops = evidence.flatMap((ev) =>
      extractTransactionHopsFromText({
        caseId: spec.caseId,
        ownerId,
        evidenceId: ev.evidenceId,
        text: ev.extractedText,
        fallbackDate: ev.eventDate,
        nowIso: spec.createdAt,
      })
    );

    const missing = evaluateMissingEvidence({
      caseId: spec.caseId,
      ownerId,
      category: spec.category,
      evidence,
      entities,
      hops,
      nowIso: spec.createdAt,
    });

    const contradictions = detectContradictions({
      caseId: spec.caseId,
      ownerId,
      evidence,
      entities,
      hops,
      nowIso: spec.createdAt,
    });

    const findings: InvestigationFinding[] = [...hops, ...missing, ...contradictions];
    const txSummary = reconstructTransactionFlows(entities, findings);

    const caseRecord: InvestigationCase = {
      caseId: spec.caseId,
      ownerId,
      caseNumber: spec.caseNumber,
      title: spec.title,
      category: spec.category,
      status: spec.status,
      summaryEn: spec.summaryEn,
      summaryTa: spec.summaryTa,
      complaintLanguage: detectLanguage(evidence.map((e) => e.extractedText).join(' ')),
      isDemo: true,
      evidenceCount: evidence.length,
      entityCount: entities.length,
      missingEvidenceCount: missing.length,
      contradictionCount: contradictions.length,
      totalDisputedAmountInr:
        txSummary.totalTransferredInr > 0 ? txSummary.totalTransferredInr : txSummary.highestClaimedAmountInr,
      lastPipelineStage: spec.status === 'review' ? 'report' : spec.status === 'analyzing' ? 'verify' : 'extract',
      createdAt: spec.createdAt,
      updatedAt: spec.createdAt,
    };

    const report = buildDeterministicReport({
      caseRecord,
      evidence,
      entities,
      findings,
      nowIso: spec.createdAt,
    });

    const auditEvents: AuditEvent[] = [
      {
        eventId: `evt_${spec.caseId}_init`,
        caseId: spec.caseId,
        ownerId,
        actorId: ownerId,
        action: 'CASE_CREATED_DEMO',
        targetType: 'case',
        targetId: spec.caseId,
        details: `Loaded synthetic demo case ${spec.caseNumber} with ${evidence.length} evidence item(s).`,
        createdAt: spec.createdAt,
      },
      ...evidence.map((ev, idx) => ({
        eventId: `evt_${spec.caseId}_ev_${idx + 1}`,
        caseId: spec.caseId,
        ownerId,
        actorId: ownerId,
        action: 'EVIDENCE_HASH_VERIFIED',
        targetType: 'evidence',
        targetId: ev.evidenceId,
        details: `SHA-256 computed (${ev.sha256Hash.slice(0, 16)}…) for ${ev.fileName}.`,
        createdAt: spec.createdAt,
      })),
    ];

    bundles.push({
      caseRecord,
      evidence,
      entities,
      findings,
      reports: [report],
      auditEvents,
    });
  }

  return bundles;
}
