import React, { useEffect, useState } from 'react';
import { Upload, X } from 'lucide-react';
import { CaseCategory } from '../shared/types';
import { createCaseInputSchema } from '../shared/validation';

interface NewCaseModalProps {
  open: boolean;
  onClose: () => void;
  onCreate: (payload: {
    caseNumber: string;
    title: string;
    category: CaseCategory;
    complaintText: string;
    fileName: string;
    sourceType: 'pasted_text' | 'txt_upload' | 'csv_upload' | 'pdf_upload';
    eventDate: string;
    rawFileSha256?: string;
    sizeBytes?: number;
  }) => Promise<void>;
}

const SAMPLE_COMPLAINT =
  'புகார்: 18/12/2026 அன்று KYC புதுப்பிப்பு என்ற பெயரில் SMS வந்தது. தொடர்பு எண் +91-98402-11904. Complainant opened https://demo-kyc-alert.example/update and transferred Rs. 19,500 to alertdesk.demo@ybl (UTR 884422119900). Email shown: help@demo-kyc-alert.example.';

function generateCaseNumber(): string {
  return `TN-CYB-2026-${String(Math.floor(100 + Math.random() * 899))}`;
}

export function NewCaseModal({ open, onClose, onCreate }: NewCaseModalProps) {
  const [caseNumber, setCaseNumber] = useState(generateCaseNumber);
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState<CaseCategory>('upi_phishing');
  const [eventDate, setEventDate] = useState(new Date().toISOString().slice(0, 10));
  const [complaintText, setComplaintText] = useState('');
  const [fileName, setFileName] = useState('intake_complaint.txt');
  const [sourceType, setSourceType] = useState<'pasted_text' | 'txt_upload' | 'csv_upload' | 'pdf_upload'>('pasted_text');
  const [rawFileSha256, setRawFileSha256] = useState<string | undefined>(undefined);
  const [sizeBytes, setSizeBytes] = useState<number | undefined>(undefined);
  const [uploading, setUploading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setCaseNumber(generateCaseNumber());
    setTitle('');
    setCategory('upi_phishing');
    setEventDate(new Date().toISOString().slice(0, 10));
    setComplaintText('');
    setFileName('intake_complaint.txt');
    setSourceType('pasted_text');
    setRawFileSha256(undefined);
    setSizeBytes(undefined);
    setError(null);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (evt: KeyboardEvent) => {
      if (evt.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setError(null);
    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const resp = await fetch('/api/evidence/parse', {
        method: 'POST',
        body: formData,
      });
      const data = await resp.json();
      if (!resp.ok) {
        setError(data?.error || 'Could not parse uploaded file.');
        return;
      }
      setFileName(data.fileName);
      setSourceType(data.sourceType);
      setComplaintText(data.extractedText);
      setRawFileSha256(data.rawFileSha256 || data.sha256Hash);
      setSizeBytes(data.sizeBytes);
      if (!title.trim()) {
        setTitle(`Intake — ${data.fileName.replace(/\.[^.]+$/, '')}`);
      }
    } catch {
      setError('Failed to reach file parsing endpoint.');
    } finally {
      setUploading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const parsed = createCaseInputSchema.safeParse({
      caseNumber: caseNumber.toUpperCase(),
      title,
      category,
      complaintText,
      eventDate,
    });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message || 'Please fix the highlighted input fields.');
      return;
    }

    setSubmitting(true);
    try {
      await onCreate({
        caseNumber: parsed.data.caseNumber,
        title: parsed.data.title,
        category: parsed.data.category,
        complaintText: parsed.data.complaintText,
        fileName,
        sourceType,
        eventDate: parsed.data.eventDate || '',
        rawFileSha256,
        sizeBytes,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create case.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-case-title"
    >
      <div className="bg-[#0d1424] border border-[#243654] rounded-xl max-w-2xl w-full max-h-[92vh] overflow-y-auto">
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#1d2b44]">
          <div>
            <h2 id="new-case-title" className="text-lg font-semibold text-white">
              Create Synthetic Case
            </h2>
            <p className="text-xs text-slate-400">
              Use fictional training data only. SHA-256 hash and entity extraction run automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close new case dialog"
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-[#1a2740] cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div
              role="alert"
              className="text-xs text-rose-300 bg-rose-950/50 border border-rose-500/30 rounded-lg p-3"
            >
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-300">Case Number</span>
              <input
                type="text"
                value={caseNumber}
                onChange={(e) => setCaseNumber(e.target.value.toUpperCase())}
                required
                className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm font-mono text-white focus:border-cyan-400 outline-none"
                placeholder="TN-CYB-2026-101"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-300">Incident Category</span>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as CaseCategory)}
                className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm text-white focus:border-cyan-400 outline-none"
              >
                <option value="upi_phishing">UPI Phishing</option>
                <option value="job_scam">Job / Task Scam</option>
                <option value="account_takeover">Account Takeover</option>
                <option value="investment_fraud">Investment Fraud</option>
                <option value="sim_swap">SIM Swap</option>
                <option value="other">Other</option>
              </select>
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <label className="block space-y-1 sm:col-span-2">
              <span className="text-xs font-medium text-slate-300">Case Title</span>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                required
                className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm text-white focus:border-cyan-400 outline-none"
                placeholder="e.g., Synthetic KYC SMS Phishing Case"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-300">Incident Date</span>
              <input
                type="date"
                value={eventDate}
                onChange={(e) => setEventDate(e.target.value)}
                className="w-full px-3 py-2 bg-[#070b14] border border-[#243654] rounded-lg text-sm font-mono text-white focus:border-cyan-400 outline-none"
              />
            </label>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span className="text-xs font-medium text-slate-300">
                Complaint Text (English, Tamil, or mixed)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setComplaintText(SAMPLE_COMPLAINT);
                    setFileName('intake_complaint.txt');
                    setSourceType('pasted_text');
                    setRawFileSha256(undefined);
                    setSizeBytes(undefined);
                    if (!title.trim()) setTitle('Synthetic KYC SMS Phishing Intake');
                  }}
                  className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  Insert sample text
                </button>
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-200 bg-[#142038] hover:bg-[#1c2c4a] border border-[#283b5c] px-2.5 py-1 rounded-md cursor-pointer">
                  <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{uploading ? 'Parsing...' : 'Upload TXT / CSV / PDF'}</span>
                  <input
                    type="file"
                    accept=".txt,.csv,.pdf"
                    onChange={handleFileChange}
                    className="sr-only"
                  />
                </label>
              </div>
            </div>
            <textarea
              value={complaintText}
              onChange={(e) => {
                setComplaintText(e.target.value);
                if (rawFileSha256 || sizeBytes !== undefined || sourceType !== 'pasted_text') {
                  setRawFileSha256(undefined);
                  setSizeBytes(undefined);
                  setSourceType('pasted_text');
                  setFileName('intake_complaint.txt');
                }
              }}
              rows={6}
              required
              aria-label="Complaint text"
              placeholder="Paste synthetic complaint narrative (Tamil or English), SMS excerpt, or upload a TXT/CSV/PDF file..."
              className="w-full px-3 py-2.5 bg-[#070b14] border border-[#243654] rounded-lg text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 outline-none font-tamil leading-relaxed"
            />
            {rawFileSha256 && (
              <p className="text-[11px] font-mono text-cyan-300 break-all">
                Raw upload digest ({fileName}): {rawFileSha256} — vault digest is computed from extracted text on save.
              </p>
            )}
          </div>

          <div className="flex items-center justify-end gap-3 pt-3 border-t border-[#1d2b44]">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-sm text-slate-300 hover:text-white hover:bg-[#162238] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || uploading}
              className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 text-sm font-semibold cursor-pointer"
            >
              {submitting ? 'Creating & Hashing...' : 'Create Case & Extract Indicators'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
