import { useEffect, useMemo, useRef, useState } from 'react';
import { Download, Printer, ShieldCheck, X } from 'lucide-react';
import {
  buildPrintableCaseReportHtml,
  computeCustodyManifestHash,
  formatFingerprintBlocks,
  type PrintReportOptions,
} from '../shared/printableReport';
import type { FullCaseBundle } from '../shared/types';
import { exportCasePrintableHtml } from '../lib/exportUtils';

interface PrintReportPreviewModalProps {
  open: boolean;
  bundle: FullCaseBundle;
  onClose: () => void;
}

const WATERMARK_PRESETS = [
  'SYNTHETIC DEMO · NOT OFFICIAL RECORD',
  'CONFIDENTIAL · WORKING COPY',
  'DRAFT · INTERNAL REVIEW ONLY',
];

export function PrintReportPreviewModal({ open, bundle, onClose }: PrintReportPreviewModalProps) {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const defaultWatermark = bundle.caseRecord.isDemo
    ? WATERMARK_PRESETS[0]
    : WATERMARK_PRESETS[1];

  const [watermarkText, setWatermarkText] = useState(defaultWatermark);
  const [investigatorName, setInvestigatorName] = useState('');
  const [investigatorBadge, setInvestigatorBadge] = useState('');
  const [unitName, setUnitName] = useState(
    bundle.caseRecord.isDemo ? 'Cyber Crime Wing (Synthetic Sandbox)' : ''
  );
  const [analystName, setAnalystName] = useState('');
  const [reviewerName, setReviewerName] = useState('');
  const [manifestHash, setManifestHash] = useState('');
  const [generatedAtIso, setGeneratedAtIso] = useState(() => new Date().toISOString());
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    if (!open) return;
    setGeneratedAtIso(new Date().toISOString());
    let active = true;
    void computeCustodyManifestHash(bundle).then((hash) => {
      if (active) setManifestHash(hash);
    });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      active = false;
      window.removeEventListener('keydown', onKey);
    };
  }, [open, bundle, onClose]);

  const options = useMemo<PrintReportOptions>(
    () => ({
      watermarkText,
      investigatorName,
      investigatorBadge,
      unitName,
      analystName,
      reviewerName,
      generatedAtIso,
      includePrintToolbar: false,
    }),
    [watermarkText, investigatorName, investigatorBadge, unitName, analystName, reviewerName, generatedAtIso]
  );

  const previewHtml = useMemo(() => {
    if (!manifestHash) return '';
    return buildPrintableCaseReportHtml(bundle, manifestHash, options);
  }, [bundle, manifestHash, options]);

  if (!open) return null;

  const handlePrint = () => {
    const win = iframeRef.current?.contentWindow;
    if (win) {
      win.focus();
      win.print();
    }
  };

  const handleDownload = async () => {
    setDownloading(true);
    try {
      await exportCasePrintableHtml(bundle, {
        ...options,
        includePrintToolbar: true,
      });
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-3 sm:p-5"
      role="dialog"
      aria-modal="true"
      aria-labelledby="print-preview-title"
    >
      <div className="bg-[#0d1424] border border-[#243654] rounded-xl w-full max-w-6xl h-[92vh] flex flex-col overflow-hidden">
        <div className="flex items-center justify-between gap-4 px-5 py-3.5 border-b border-[#1d2b44] bg-[#0a101e]">
          <div className="min-w-0">
            <h2 id="print-preview-title" className="text-base font-semibold text-white truncate">
              PDF / Print Forensic Dossier — {bundle.caseRecord.caseNumber}
            </h2>
            <p className="text-xs text-slate-400">
              Watermarked A4 print layout with SHA-256 chain-of-custody signature block &amp; sign-off lines
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleDownload()}
              disabled={downloading || !manifestHash}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#142038] hover:bg-[#1e2f4f] border border-[#2a3f63] text-xs text-slate-200 disabled:opacity-50 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              {downloading ? 'Preparing...' : 'Download HTML'}
            </button>
            <button
              type="button"
              onClick={handlePrint}
              disabled={!manifestHash}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold cursor-pointer"
            >
              <Printer className="w-3.5 h-3.5" aria-hidden="true" />
              Print / Save PDF
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close print preview"
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#1a2740] cursor-pointer"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0">
          {/* Controls Sidebar */}
          <aside className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-[#1d2b44] bg-[#0a101d] p-4 overflow-y-auto space-y-4">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300" htmlFor="print-watermark-preset">
                Watermark Preset
              </label>
              <select
                id="print-watermark-preset"
                value={WATERMARK_PRESETS.includes(watermarkText) ? watermarkText : '__custom'}
                onChange={(e) => {
                  if (e.target.value !== '__custom') setWatermarkText(e.target.value);
                }}
                className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs text-slate-100 outline-none focus:border-cyan-400"
              >
                {WATERMARK_PRESETS.map((preset) => (
                  <option key={preset} value={preset}>
                    {preset}
                  </option>
                ))}
                <option value="__custom">Custom watermark text...</option>
              </select>
              <input
                type="text"
                value={watermarkText}
                onChange={(e) => setWatermarkText(e.target.value)}
                maxLength={60}
                aria-label="Custom watermark text"
                placeholder="Watermark text"
                className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs font-mono text-amber-200 outline-none focus:border-cyan-400"
              />
            </div>

            <div className="border-t border-[#1a263b] pt-3 space-y-2.5">
              <p className="text-xs font-semibold text-white">Pre-Fill Sign-Off Fields</p>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Optional labels printed on the signature block. Leave blank for handwritten ink sign-off.
              </p>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Investigating Officer Name</span>
                <input
                  type="text"
                  value={investigatorName}
                  onChange={(e) => setInvestigatorName(e.target.value)}
                  maxLength={80}
                  placeholder="e.g., Insp. A. Demo"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs text-slate-100 outline-none focus:border-cyan-400"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Rank / Badge ID</span>
                <input
                  type="text"
                  value={investigatorBadge}
                  onChange={(e) => setInvestigatorBadge(e.target.value)}
                  maxLength={40}
                  placeholder="e.g., TN-CYB-DEMO-01"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs font-mono text-slate-100 outline-none focus:border-cyan-400"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Unit / Cyber Station</span>
                <input
                  type="text"
                  value={unitName}
                  onChange={(e) => setUnitName(e.target.value)}
                  maxLength={80}
                  placeholder="e.g., Cyber Crime Wing"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs text-slate-100 outline-none focus:border-cyan-400"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Forensic Analyst</span>
                <input
                  type="text"
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  maxLength={80}
                  placeholder="Optional analyst name/ID"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs text-slate-100 outline-none focus:border-cyan-400"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Reviewing Officer</span>
                <input
                  type="text"
                  value={reviewerName}
                  onChange={(e) => setReviewerName(e.target.value)}
                  maxLength={80}
                  placeholder="Optional supervisor name"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-[#243654] rounded-md text-xs text-slate-100 outline-none focus:border-cyan-400"
                />
              </label>
            </div>

            <div className="border-t border-[#1a263b] pt-3 space-y-1.5">
              <div className="flex items-center gap-1.5 text-xs font-medium text-emerald-300">
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                Custody Manifest SHA-256
              </div>
              <p className="text-[10px] font-mono text-slate-300 bg-[#070b14] border border-[#1d2b44] rounded p-2 break-words leading-relaxed">
                {manifestHash ? formatFingerprintBlocks(manifestHash) : 'Computing digest...'}
              </p>
              <p className="text-[11px] text-slate-500 leading-relaxed">
                Verify-only integrity fingerprint covering sorted evidence SHA-256 digests and report metadata. Not a PKI digital signature.
              </p>
            </div>
          </aside>

          {/* Sandboxed Paper Preview */}
          <div className="lg:col-span-9 bg-[#cbd5e1] overflow-hidden min-h-[320px]">
            {previewHtml ? (
              <iframe
                ref={iframeRef}
                title={`Print preview for ${bundle.caseRecord.caseNumber}`}
                srcDoc={previewHtml}
                sandbox="allow-modals allow-same-origin"
                className="w-full h-full border-0 bg-[#e2e8f0]"
              />
            ) : (
              <div className="h-full flex items-center justify-center text-sm text-slate-700">
                Computing chain-of-custody manifest digest...
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
