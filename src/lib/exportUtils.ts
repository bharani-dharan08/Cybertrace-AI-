import { buildCaseCsvExport } from '../shared/forensics';
import {
  buildPrintableCaseReportHtml,
  computeCustodyManifestHash,
  type PrintReportOptions,
} from '../shared/printableReport';
import { FullCaseBundle } from '../shared/types';

function triggerDownload(content: string, fileName: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportCaseJson(bundle: FullCaseBundle) {
  const safeName = bundle.caseRecord.caseNumber.replace(/[^A-Za-z0-9\-]/g, '_');
  triggerDownload(JSON.stringify(bundle, null, 2), `${safeName}_bundle.json`, 'application/json;charset=utf-8');
}

export function exportCaseCsv(bundle: FullCaseBundle) {
  const safeName = bundle.caseRecord.caseNumber.replace(/[^A-Za-z0-9\-]/g, '_');
  const csv = buildCaseCsvExport(bundle);
  triggerDownload(csv, `${safeName}_indicators.csv`, 'text/csv;charset=utf-8');
}

export async function exportCasePrintableHtml(
  bundle: FullCaseBundle,
  options: PrintReportOptions = {}
) {
  const safeName = bundle.caseRecord.caseNumber.replace(/[^A-Za-z0-9\-]/g, '_');
  const manifestHash = await computeCustodyManifestHash(bundle);
  const html = buildPrintableCaseReportHtml(bundle, manifestHash, {
    ...options,
    includePrintToolbar: true,
  });
  triggerDownload(html, `${safeName}_report.html`, 'text/html;charset=utf-8');
}
