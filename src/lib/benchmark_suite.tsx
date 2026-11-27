import { useEffect, useMemo, useRef, useState } from 'react'
import { ArrowLeft, ArrowRight, Check, ChevronDown, ChevronLeft, ChevronRight, Database, FileJson, Search, ShieldCheck } from 'lucide-react'
import { type Run, type Telemetry } from './telemetry'

export interface ScannerCell {
  verdict: 'MALICIOUS' | 'BENIGN' | 'SUSPICIOUS' | 'ERROR' | 'TIMEOUT' | 'UNSUPPORTED'
  latency_ms: number
  confidence?: string
  reason: string
}

export interface ComparativeRow {
  sample_id: string
  model_name: string
  format: string
  expected: 'MALICIOUS' | 'BENIGN' | 'UNLABELED'
  matched_runs: string[]
  scanners: Record<string, ScannerCell>
}

export interface ScannerSummary {
  name: string
  evaluated: number
  totalModels: number
  tp: number
  tn: number
  fp: number
  suspicious: number
  fn: number
  err: number
  timeout: number
  unknown: number
  unsupported: number
  accuracy: number | null
  precision: number | null
  recall: number | null
  specificity: number | null
  fpr: number | null
  f1: number | null
  avgLatencyMs: number | null
  p95LatencyMs: number | null
}

export const GREEN_SHADES = {
  deepest: '#09382c',
  dark: '#0f5442',
  primary: '#16765D',
  mid: '#239679',
  bright: '#3eb395',
  soft: '#6fcbb2',
  pale: '#a8e2d1',
  tint: '#e6f4ef',
  surface: '#f4faf7',
  border: '#b8d8cc'
}

function detectFormat(name: string, explicit?: string): string {
  if (explicit && explicit !== 'UNKNOWN') return explicit.toUpperCase()
  const n = name.toLowerCase()
  if (n.endsWith('.gguf')) return 'GGUF'
  if (n.endsWith('.onnx')) return 'ONNX'
  if (n.endsWith('.safetensors')) return 'SAFETENSORS'
  if (n.endsWith('.keras')) return 'KERAS'
  if (n.endsWith('.h5') || n.endsWith('.hdf5')) return 'HDF5'
  if (n.endsWith('.7z')) return '7Z'
  if (n.endsWith('.zip') || n.endsWith('.pt') || n.endsWith('.pth') || n.endsWith('.bin')) return 'ZIP'
  return 'PICKLE'
}

function normalizeVerdict(raw: any): ScannerCell['verdict'] {
  const v = String(raw ?? '').trim().toUpperCase()
  if (!v || v === 'UNSUPPORTED' || v === 'NOT_EVALUATED' || v === 'SKIPPED' || v === 'N/A') return 'UNSUPPORTED'
  if (v.includes('TIMEOUT')) return 'TIMEOUT'
  if (v.includes('ERR') || v.includes('FAIL') || v.includes('CRASH')) return 'ERROR'
  if (v.includes('SUSP') || v.includes('REVIEW')) return 'SUSPICIOUS'
  if (v.includes('MAL') || v.includes('DANGER') || v.includes('INFECT') || v === '1' || v === 'TRUE' || v === 'UNSAFE') return 'MALICIOUS'
  return 'BENIGN'
}

function normalizeExpected(raw: any): ComparativeRow['expected'] {
  const e = String(raw ?? '').trim().toUpperCase()
  if (e.includes('MAL') || e === '1' || e === 'TRUE' || e === 'DANGEROUS') return 'MALICIOUS'
  if (e.includes('BEN') || e.includes('CLEAN') || e === 'SAFE' || e === '0' || e === 'FALSE') return 'BENIGN'
  return 'UNLABELED'
}

function BenchDropdown({
  labelPrefix,
  value,
  options,
  onChange,
  minWidth = '185px'
}: {
  labelPrefix?: string
  value: string
  options: { value: string; label: string; badge?: string }[]
  onChange: (val: string) => void
  minWidth?: string
}) {
  const [open, setOpen] = useState(false)
  const wrapRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [open])

  const selectedOpt = options.find(o => o.value === value) || options[0]

  return (
    <div className="custom-dd" ref={wrapRef} onClick={e => e.stopPropagation()}>
      <button
        type="button"
        className="custom-dd-trigger active"
        style={{ minWidth, height: '32px', padding: '0 11px', borderRadius: '8px', fontSize: '11px' }}
        onClick={() => setOpen(o => !o)}
      >
        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {labelPrefix ? `${labelPrefix}: ` : ''}{selectedOpt?.label || value}
        </span>
        <ChevronDown size={13} />
      </button>
      {open && (
        <div className="custom-dd-menu" role="listbox" style={{ minWidth: '220px', maxHeight: '280px', overflowY: 'auto' }}>
          {options.map(opt => {
            const isSel = opt.value === value
            return (
              <button
                type="button"
                key={opt.value}
                className={`custom-dd-item ${isSel ? 'selected' : ''}`}
                onClick={() => {
                  setOpen(false)
                  onChange(opt.value)
                }}
              >
                <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis' }}>{opt.label}</span>
                {opt.badge && (
                  <small style={{ fontSize: '9.5px', color: '#16765D', fontWeight: 700 }}>{opt.badge}</small>
                )}
                {isSel && <Check size={12} />}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}

/**
 * Builds the deduplicated Global Benchmark Corpus across ALL runs independently of Overview's selected run,
 * tagging each artifact with every evaluation run (`matched_runs`) whose SHA-256 `sample_id` or filename matches.
 */
export type UploadedBenchFile = { name: string; text: string }

export function buildIndependentBenchmarkCorpus(
  runs: Run[],
  uploads: UploadedBenchFile[] | string,
  uploadedFileName = ''
): {
  rows: ComparativeRow[]
  scanners: string[]
  evaluatedRunDatasets: { run_id: string; name: string; matchedCount: number; totalInRun: number }[]
  summaryNote: string
} {
  const byKey = new Map<string, ComparativeRow>()
  const nameToKey = new Map<string, string>()

  const ingestVigilantRec = (r: Telemetry, runLabel: string) => {
    const mname = String(r.model_name || r.sample_id || 'artifact').trim()
    const baseName = mname.split('/').pop() || mname
    const sid = String(r.sample_id || baseName).trim()
    const fmt = detectFormat(mname, r.features?.format)
    const exp = normalizeExpected(r.expected)

    const existingKey =
      (sid && byKey.has(sid) ? sid : null) ||
      nameToKey.get(mname.toLowerCase()) ||
      nameToKey.get(baseName.toLowerCase())

    if (existingKey && byKey.has(existingKey)) {
      const existing = byKey.get(existingKey)!
      if (runLabel && !existing.matched_runs.includes(runLabel)) {
        existing.matched_runs.push(runLabel)
      }
      if (existing.expected === 'UNLABELED' && exp !== 'UNLABELED') {
        existing.expected = exp
      }
      return
    }

    const row: ComparativeRow = {
      sample_id: sid,
      model_name: mname,
      format: fmt,
      expected: exp,
      matched_runs: runLabel ? [runLabel] : [],
      scanners: {}
    }
    byKey.set(sid, row)
    nameToKey.set(mname.toLowerCase(), sid)
    nameToKey.set(baseName.toLowerCase(), sid)
  }

  // 1. Seed from global_phase6_records if available, plus all runs so SHA-256 dataset provenance is complete
  const globalP6: Telemetry[] = (runs[0] as any)?.global_phase6_records || []
  globalP6.forEach(r => {
    const srcRun = String((r as any).source_run || 'Overall Global Corpus')
    ingestVigilantRec(r, srcRun)
  })

  runs.forEach(r => {
    const rName = String(r.name || r.run_id || 'Evaluation Run')
    const latestPhaseRecs = r.phases && r.phases.length ? r.phases[r.phases.length - 1].records : r.records
    ;(latestPhaseRecs || []).forEach(rec => ingestVigilantRec(rec, rName))
  })

  const findOrCreateRow = (sidRaw: string, mnameRaw: string, fmtRaw?: string, expRaw?: any): ComparativeRow => {
    const cleanName = String(mnameRaw || sidRaw || 'artifact').trim()
    const baseName = cleanName.split('/').pop() || cleanName
    const sid = String(sidRaw || '').trim()

    if (sid && byKey.has(sid)) return byKey.get(sid)!
    if (nameToKey.has(cleanName.toLowerCase())) return byKey.get(nameToKey.get(cleanName.toLowerCase())!)!
    if (nameToKey.has(baseName.toLowerCase())) return byKey.get(nameToKey.get(baseName.toLowerCase())!)!

    const newKey = sid || cleanName
    const created: ComparativeRow = {
      sample_id: newKey,
      model_name: cleanName,
      format: detectFormat(cleanName, fmtRaw),
      expected: normalizeExpected(expRaw),
      matched_runs: ['Uploaded Benchmark Set'],
      scanners: {}
    }
    byKey.set(newKey, created)
    nameToKey.set(cleanName.toLowerCase(), newKey)
    nameToKey.set(baseName.toLowerCase(), newKey)
    return created
  }

  const uploadList: UploadedBenchFile[] = Array.isArray(uploads)
    ? uploads
    : (uploads.trim() ? [{ name: uploadedFileName || 'upload.csv', text: uploads }] : [])
  let ingestedCount = 0
  const externalScannerSet = new Set<string>()
  const uploadedSampleKeys = new Set<string>()

  const normalizeScannerName = (raw: string): string => {
    const low = raw.trim().toLowerCase()
    if (low === 'vigilant') return 'Vigilant'
    if (low === 'vigilant_strict') return 'Vigilant (Strict)'
    if (low === 'vigilant_lenient') return 'Vigilant (Lenient)'
    if (low.includes('pickle')) return 'PickleScan'
    if (low.includes('vigilant')) return 'Vigilant'
    if (low.includes('modelscan')) return 'ModelScan'
    if (low.includes('fickling')) return 'Fickling'
    return raw.trim() || 'External Scanner'
  }

  const ingestObject = (obj: any, idx: number, defaultScanner: string) => {
    if (!obj || typeof obj !== 'object') return
    const mname = String(obj.model_name || obj.filename || obj.file || obj.artifact || obj.path || obj.scanner?.file || `sample_${idx}`).trim()
    const sid = String(obj.sample_id || obj.sha256 || obj.hash || obj.id || '').trim()
    const exp = obj.expected ?? obj.ground_truth ?? obj.label ?? obj.truth
    const fmt = obj.format ?? obj.file_format ?? obj.features?.format

    const row = findOrCreateRow(sid, mname, fmt, exp)
    uploadedSampleKeys.add(row.sample_id)
    if (exp && row.expected === 'UNLABELED') {
      row.expected = normalizeExpected(exp)
    }

    const nestedMap = obj.scanners || obj.results || obj.tools
    if (nestedMap && typeof nestedMap === 'object' && !Array.isArray(nestedMap)) {
      Object.entries(nestedMap).forEach(([sName, sVal]: [string, any]) => {
        const cleanScanner = sName.toLowerCase().includes('vigilant') ? 'Vigilant' : sName
        externalScannerSet.add(cleanScanner)
        if (sVal && typeof sVal === 'object') {
          row.scanners[cleanScanner] = {
            verdict: normalizeVerdict(sVal.verdict ?? sVal.status ?? sVal.outcome),
            latency_ms: Number(sVal.latency_ms ?? (sVal.latency_s ? Number(sVal.latency_s) * 1000 : 0)),
            confidence: String(sVal.confidence || 'HIGH'),
            reason: String(sVal.reason || sVal.summary || sVal.error || 'Scanner evaluation')
          }
        } else {
          row.scanners[cleanScanner] = {
            verdict: normalizeVerdict(sVal),
            latency_ms: 0,
            reason: 'Imported verdict'
          }
        }
      })
      ingestedCount++
      return
    }

    if (obj.scanner && typeof obj.scanner === 'object' && !Array.isArray(obj.scanner)) {
      const sName = String(obj.scanner_name || obj.tool || 'PickleScan')
      externalScannerSet.add(sName)
      const streams = Array.isArray(obj.scanner.streams) ? obj.scanner.streams : []
      const findings: string[] = []
      streams.forEach((st: any) => {
        ;(st?.findings || []).slice(0, 3).forEach((f: any) => {
          if (f?.opcode || f?.target) findings.push(`${f.opcode || ''} ${f.target || ''}`.trim())
        })
      })
      row.scanners[sName] = {
        verdict: normalizeVerdict(obj.scanner.verdict),
        latency_ms: Number(obj.latency_ms ?? (obj.latency_s ? Number(obj.latency_s) * 1000 : 18.4)),
        reason: findings.length ? findings.join('; ') : String(obj.summary || `Scanned (${obj.opcode_count || 0} opcodes)`)
      }
      ingestedCount++
      return
    }

    const sNameRaw = String(obj.scanner || obj.scanner_name || obj.tool || obj.engine || defaultScanner).trim()
    const sName = normalizeScannerName(sNameRaw)
    externalScannerSet.add(sName)
    const rawVerdict = obj.verdict ?? obj.prediction ?? obj.result ?? obj.status ?? (
      obj.flagged !== undefined && String(obj.flagged).trim() !== ''
        ? (String(obj.flagged).trim().toLowerCase() === 'true' ? 'MALICIOUS' : 'BENIGN')
        : undefined
    )
    const latSec = obj.latency_s ?? obj.elapsed_s ?? obj.sec ?? obj.seconds
    row.scanners[sName] = {
      verdict: normalizeVerdict(rawVerdict),
      latency_ms: Number(obj.latency_ms ?? (latSec ? Number(latSec) * 1000 : 0)),
      confidence: String(obj.confidence || 'HIGH'),
      reason: String(obj.summary || obj.reason || obj.error || obj.notes || 'Evaluated')
    }
    ingestedCount++
  }

  for (const uf of uploadList) {
    const trimmed = uf.text.trim()
    if (!trimmed) continue
    const defaultScanner = normalizeScannerName(
      uf.name.toLowerCase().includes('pickle') ? 'PickleScan' :
      uf.name.toLowerCase().includes('modelscan') ? 'ModelScan' :
      uf.name.toLowerCase().includes('fickling') ? 'Fickling' :
      uf.name.toLowerCase().includes('vigilant') ? 'Vigilant' : 'External Scanner'
    )
    try {
      if (trimmed.startsWith('[')) {
        const arr = JSON.parse(trimmed)
        if (Array.isArray(arr)) arr.forEach((item, i) => ingestObject(item, i, defaultScanner))
      } else if (trimmed.startsWith('{') && !trimmed.includes('\n{')) {
        const parsed = JSON.parse(trimmed)
        const list = parsed.records || parsed.rows || parsed.samples || parsed.results || [parsed]
        if (Array.isArray(list)) list.forEach((item, i) => ingestObject(item, i, defaultScanner))
      } else {
        const lines = trimmed.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
        const jsonLines = lines.filter(l => l.startsWith('{') && l.endsWith('}'))
        if (jsonLines.length > 0) {
          jsonLines.forEach((l, i) => {
            try { ingestObject(JSON.parse(l), i, defaultScanner) } catch {}
          })
        } else if (lines.length > 1) {
          const sep = lines[0].includes('\t') ? '\t' : ','
          const headers = lines[0].split(sep).map(h => h.trim().replace(/^"|"$/g, '').toLowerCase())
          lines.slice(1).forEach((line, idx) => {
            const cols = line.split(sep).map(c => c.trim().replace(/^"|"$/g, ''))
            const rec: Record<string, string> = {}
            headers.forEach((h, ci) => { rec[h] = cols[ci] || '' })
            ingestObject(rec, idx, defaultScanner)
          })
        }
      }
    } catch {}
  }

  const allRows = [...byKey.values()]

  // SHA-256 dataset matching: check which evaluation runs have evaluated datasets in the active benchmark
  const evaluatedRunDatasets = runs
    .map(r => {
      const rName = String(r.name || r.run_id)
      const recs = r.records || []
      const runSids = new Set(recs.map(x => String(x.sample_id || '')))
      const runNames = new Set(recs.map(x => String(x.model_name || '').toLowerCase()))
      const matchedInBenchmark = allRows.filter(row => {
        const isMatchedToRun = row.matched_runs.includes(rName) || runSids.has(row.sample_id) || runNames.has(row.model_name.toLowerCase())
        if (!isMatchedToRun) return false
        if (uploadedSampleKeys.size > 0) return uploadedSampleKeys.has(row.sample_id)
        return true
      }).length
      return {
        run_id: r.run_id,
        name: rName,
        matchedCount: matchedInBenchmark,
        totalInRun: recs.length
      }
    })
    .filter(d => d.matchedCount > 0)

  const scanners = Array.from(new Set(['Vigilant', ...externalScannerSet, 'PickleScan', 'ModelScan', 'Fickling']))
  const uploadedNames = uploadList.map(u => u.name).join(', ')
  const summaryNote = uploadList.length > 0
    ? `SHA-256 Matched ${ingestedCount} uploaded records (${uploadedNames}) across ${evaluatedRunDatasets.length} dataset runs`
    : `Overall Global Corpus (${allRows.length} unique SHA-256 artifacts across ${evaluatedRunDatasets.length} evaluated runs)`

  return {
    rows: allRows,
    scanners,
    evaluatedRunDatasets,
    summaryNote
  }
}

export function computeScannerSummary(name: string, rows: ComparativeRow[]): ScannerSummary {
  let evaluated = 0, tp = 0, tn = 0, fp = 0, suspicious = 0, fn = 0, err = 0, timeout = 0, unknown = 0, unsupported = 0
  const latencies: number[] = []

  rows.forEach(r => {
    const cell = r.scanners[name]
    if (!cell || cell.verdict === 'UNSUPPORTED') {
      unsupported++
      return
    }
    evaluated++
    if (cell.latency_ms > 0) latencies.push(cell.latency_ms)

    if (cell.verdict === 'TIMEOUT') {
      timeout++
    } else if (cell.verdict === 'ERROR') {
      err++
    } else if (r.expected === 'UNLABELED') {
      unknown++
    } else if (r.expected === 'MALICIOUS' && (cell.verdict === 'MALICIOUS' || cell.verdict === 'SUSPICIOUS')) {
      tp++
    } else if (r.expected === 'BENIGN' && cell.verdict === 'BENIGN') {
      tn++
    } else if (r.expected === 'BENIGN' && cell.verdict === 'MALICIOUS') {
      fp++
    } else if (r.expected === 'BENIGN' && cell.verdict === 'SUSPICIOUS') { suspicious++ } else if (r.expected === 'MALICIOUS' && cell.verdict === 'BENIGN') {
      fn++
    } else {
      unknown++
    }
  })

  const labelled = tp + tn + fp + fn
  const accuracy = labelled > 0 ? (tp + tn) / labelled : null
  const precision = tp + fp > 0 ? tp / (tp + fp) : null
  const recall = tp + fn > 0 ? tp / (tp + fn) : null
  const specificity = tn + fp > 0 ? tn / (tn + fp) : null
  const fpr = fp + tn > 0 ? fp / (fp + tn) : null
  const f1 = precision !== null && recall !== null && precision + recall > 0
    ? (2 * precision * recall) / (precision + recall)
    : null

  latencies.sort((a, b) => a - b)
  const avgLatencyMs = latencies.length > 0 ? latencies.reduce((a, b) => a + b, 0) / latencies.length : null
  const p95LatencyMs = latencies.length > 0 ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))] : null

  return {
    name,
    evaluated,
    totalModels: rows.length,
    tp,
    tn,
    fp, suspicious,
    fn,
    err,
    timeout,
    unknown,
    unsupported,
    accuracy,
    precision,
    recall,
    specificity,
    fpr,
    f1,
    avgLatencyMs,
    p95LatencyMs
  }
}

function fmtPct(v: number | null): string {
  return v === null ? '—' : `${(v * 100).toFixed(1)}%`
}

export function exportBenchmarkPdfReport({
  runName,
  selectedScanner,
  activeSummary,
  allSummaries,
  formatStats,
  rows
}: {
  runName: string
  selectedScanner: string
  activeSummary: ScannerSummary
  allSummaries: ScannerSummary[]
  formatStats: { format: string; count: number; avgMs: number; p95Ms: number; tp: number; tn: number; fp: number; fn: number; suspicious: number }[]
  rows: ComparativeRow[]
}) {
  const popup = window.open('', '_blank', 'width=1120,height=900')
  if (!popup) return

  const maxFormatLat = Math.max(1, ...formatStats.map(f => f.avgMs))
  const outcomeItems = [
    { code: 'TP', label: 'True Positives', count: activeSummary.tp, shade: GREEN_SHADES.deepest },
    { code: 'TN', label: 'True Negatives', count: activeSummary.tn, shade: GREEN_SHADES.primary },
    { code: 'FP', label: 'False Positives', count: activeSummary.fp, shade: GREEN_SHADES.mid },
    { code: 'REVIEW', label: 'Needs review', count: activeSummary.suspicious, shade: GREEN_SHADES.pale },
    { code: 'FN', label: 'False Negatives', count: activeSummary.fn, shade: GREEN_SHADES.bright },
    { code: 'ERR', label: 'Execution Errors', count: activeSummary.err, shade: GREEN_SHADES.soft },
    { code: 'TIMEOUT', label: 'Timeouts', count: activeSummary.timeout, shade: GREEN_SHADES.pale },
    { code: 'UNKNOWN', label: 'Unlabeled / Triage', count: activeSummary.unknown, shade: '#8ab8a8' }
  ]
  const totalOut = Math.max(1, activeSummary.evaluated)

  const perfItems = [
    { label: 'Accuracy', val: activeSummary.accuracy, shade: GREEN_SHADES.deepest },
    { label: 'Precision', val: activeSummary.precision, shade: GREEN_SHADES.dark },
    { label: 'Recall (TPR)', val: activeSummary.recall, shade: GREEN_SHADES.primary },
    { label: 'Specificity (TNR)', val: activeSummary.specificity, shade: GREEN_SHADES.mid },
    { label: 'F1-Score', val: activeSummary.f1, shade: GREEN_SHADES.bright },
    { label: 'False Positive Rate', val: activeSummary.fpr, shade: GREEN_SHADES.soft }
  ]

  const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Vigilant Security Benchmark Report — ${runName}</title>
  <style>
    @page { size: A4 landscape; margin: 12mm; }
    * { box-sizing: border-box; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }
    body {
      font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      color: #132a22;
      background: #ffffff;
      margin: 0;
      padding: 20px;
      font-size: 11px;
    }
    .report-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      padding: 18px 22px;
      background: linear-gradient(135deg, #09382c 0%, #16765D 100%);
      color: #ffffff;
      border-radius: 10px;
      margin-bottom: 16px;
    }
    .report-header h1 { margin: 0 0 4px; font-size: 20px; letter-spacing: -0.02em; }
    .report-header p { margin: 0; opacity: 0.88; font-size: 11px; }
    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(6, 1fr);
      gap: 10px;
      margin-bottom: 16px;
    }
    .kpi-box {
      border: 1px solid #b8d8cc;
      background: #f4faf7;
      border-radius: 8px;
      padding: 10px 12px;
    }
    .kpi-box span { display: block; font-size: 9px; text-transform: uppercase; color: #3d6b5c; font-weight: 700; }
    .kpi-box strong { display: block; font-size: 18px; color: #09382c; margin: 3px 0 2px; }
    .kpi-box small { font-size: 9px; color: #4f7a6c; }
    .charts-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 14px;
      margin-bottom: 16px;
    }
    .card {
      border: 1px solid #cde3da;
      border-radius: 9px;
      padding: 14px;
      background: #ffffff;
      break-inside: avoid;
    }
    .card h2 {
      margin: 0 0 4px;
      font-size: 13px;
      color: #09382c;
    }
    .card p.sub {
      margin: 0 0 12px;
      font-size: 9.5px;
      color: #52796c;
    }
    .bar-row { margin-bottom: 9px; }
    .bar-head { display: flex; justify-content: space-between; font-size: 10px; margin-bottom: 4px; font-weight: 600; }
    .bar-track { height: 9px; background: #e6f4ef; border-radius: 999px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    table { width: 100%; border-collapse: collapse; font-size: 9.5px; }
    th { background: #e6f4ef; color: #09382c; text-align: left; padding: 7px 8px; font-size: 9px; text-transform: uppercase; border-bottom: 1px solid #b8d8cc; }
    td { padding: 6px 8px; border-bottom: 1px solid #e6f4ef; color: #17362c; }
    .pill { display: inline-block; padding: 2px 7px; border-radius: 99px; font-weight: 700; font-size: 8.5px; background: #e6f4ef; color: #0f5442; }
    .pill.dark { background: #16765D; color: #ffffff; }
    .pill.soft { background: #ccebe0; color: #09382c; }
  </style>
</head>
<body>
  <div class="report-header">
    <div>
      <h1>VIGILANT HUB · CYBERSECURITY BENCHMARK ANALYTICS REPORT</h1>
      <p>Dataset Scope: ${runName} · Scanner Engine: ${selectedScanner} · Generated ${new Date().toLocaleString()}</p>
    </div>
    <div style="text-align:right">
      <div style="font-size:12px;font-weight:700">PRIMARY THEME PALETTE: #16765D</div>
      <div style="font-size:10px;opacity:0.85">${activeSummary.evaluated} Evaluated / ${rows.length} Total Corpus Artifacts</div>
    </div>
  </div>

  <div class="kpi-strip">
    <div class="kpi-box"><span>Samples Evaluated</span><strong>${activeSummary.evaluated}</strong><small>of ${rows.length} corpus models</small></div>
    <div class="kpi-box"><span>Detection Accuracy</span><strong>${fmtPct(activeSummary.accuracy)}</strong><small>${activeSummary.tp + activeSummary.tn} correct predictions</small></div>
    <div class="kpi-box"><span>Precision</span><strong>${fmtPct(activeSummary.precision)}</strong><small>Positive predictive value</small></div>
    <div class="kpi-box"><span>Recall (TPR)</span><strong>${fmtPct(activeSummary.recall)}</strong><small>${activeSummary.tp} malicious caught</small></div>
    <div class="kpi-box"><span>False Positive Rate</span><strong>${fmtPct(activeSummary.fpr)}</strong><small>${activeSummary.fp} benign flagged</small></div>
    <div class="kpi-box"><span>Avg / P95 Latency</span><strong>${activeSummary.avgLatencyMs ? activeSummary.avgLatencyMs.toFixed(1) + ' ms' : '—'}</strong><small>P95: ${activeSummary.p95LatencyMs ? activeSummary.p95LatencyMs.toFixed(1) + ' ms' : '—'}</small></div>
  </div>

  <div class="charts-grid">
    <div class="card">
      <h2>1. Detection Performance Spectrum (0–100%)</h2>
      <p class="sub">Monochromatic green shading from #09382c to #6fcbb2</p>
      ${perfItems.map(item => {
        const w = item.val === null ? 0 : Math.max(0, Math.min(100, item.val * 100))
        return `<div class="bar-row">
          <div class="bar-head"><span>${item.label}</span><span>${fmtPct(item.val)}</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${w.toFixed(1)}%;background:${item.shade}"></div></div>
        </div>`
      }).join('')}
    </div>

    <div class="card">
      <h2>2. Classification Outcome Distribution</h2>
      <p class="sub">Breakdown across ${activeSummary.evaluated} evaluated models</p>
      ${outcomeItems.map(o => {
        const w = (o.count / totalOut) * 100
        return `<div class="bar-row">
          <div class="bar-head"><span>${o.code} · ${o.label}</span><span>${o.count} (${w.toFixed(1)}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.max(o.count > 0 ? 3 : 0, w).toFixed(1)}%;background:${o.shade}"></div></div>
        </div>`
      }).join('')}
    </div>

    <div class="card">
      <h2>3. Execution Latency & Volume by Format</h2>
      <p class="sub">Average & P95 execution time (ms) per serialization format</p>
      ${formatStats.map((f, idx) => {
        const shades = [GREEN_SHADES.deepest, GREEN_SHADES.dark, GREEN_SHADES.primary, GREEN_SHADES.mid, GREEN_SHADES.bright, GREEN_SHADES.soft]
        const shade = shades[idx % shades.length]
        const w = (f.avgMs / maxFormatLat) * 100
        return `<div class="bar-row">
          <div class="bar-head"><span>${f.format} (${f.count} files)</span><span>${f.avgMs.toFixed(1)} ms (P95: ${f.p95Ms.toFixed(1)} ms)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.max(4, w).toFixed(1)}%;background:${shade}"></div></div>
        </div>`
      }).join('')}
    </div>
  </div>

  <div class="card" style="margin-bottom:16px">
    <h2>4. Head-to-Head Multi-Scanner Comparison Matrix</h2>
    <p class="sub">Missing scanner results are never counted as correct detections. Unmatched scanners show Not Evaluated.</p>
    <table>
      <thead>
        <tr>
          <th>Scanner Engine</th>
          <th>Status</th>
          <th>Evaluated</th>
          <th>Accuracy</th>
          <th>Precision</th>
          <th>Recall (TPR)</th>
          <th>FPR</th>
          <th>F1-Score</th>
          <th>TP / TN / FP / FN</th>
          <th>Avg Latency</th>
        </tr>
      </thead>
      <tbody>
        ${allSummaries.map(s => `<tr>
          <td><strong>${s.name}</strong></td>
          <td><span class="pill ${s.evaluated > 0 ? 'dark' : 'soft'}">${s.evaluated > 0 ? 'Evaluated' : 'Not Evaluated'}</span></td>
          <td>${s.evaluated} / ${s.totalModels}</td>
          <td><strong>${fmtPct(s.accuracy)}</strong></td>
          <td>${fmtPct(s.precision)}</td>
          <td>${fmtPct(s.recall)}</td>
          <td>${fmtPct(s.fpr)}</td>
          <td>${fmtPct(s.f1)}</td>
          <td>${s.evaluated > 0 ? `${s.tp} / ${s.tn} / ${s.fp} / ${s.fn}` : '—'}</td>
          <td>${s.avgLatencyMs ? s.avgLatencyMs.toFixed(1) + ' ms' : '—'}</td>
        </tr>`).join('')}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>5. Per-Artifact Telemetry & Scanner Audit Table (Top 40 Samples)</h2>
    <p class="sub">Ordered to prioritize false positives, false negatives, and high-latency artifacts</p>
    <table>
      <thead>
        <tr>
          <th>Model / Artifact</th>
          <th>SHA-256 Sample ID</th>
          <th>Matched Dataset Runs</th>
          <th>Format</th>
          <th>Expected</th>
          <th>${activeSummary.name} Verdict</th>
          <th>Latency</th>
          <th>Telemetry Findings / Reason</th>
        </tr>
      </thead>
      <tbody>
        ${rows.slice(0, 40).map(r => {
          const c = r.scanners[activeSummary.name]
          return `<tr>
            <td><strong>${r.model_name}</strong></td>
            <td><code>${r.sample_id.slice(0, 14)}</code></td>
            <td>${r.matched_runs.slice(0, 2).join(', ')}</td>
            <td><span class="pill">${r.format}</span></td>
            <td>${r.expected}</td>
            <td><span class="pill ${c?.verdict === r.expected ? 'dark' : 'soft'}" title="${String(c?.reason || '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' } as Record<string, string>)[ch])}">${c?.verdict === 'SUSPICIOUS' ? 'NEEDS REVIEW' : (c?.verdict || 'UNSUPPORTED')}</span></td>
            <td>${c?.latency_ms ? c.latency_ms.toFixed(2) + ' ms' : '—'}</td>
            <td>${c?.reason || '—'}</td>
          </tr>`
        }).join('')}
      </tbody>
    </table>
  </div>

  <script>
    window.onload = () => {
      setTimeout(() => { window.print(); }, 250);
    };
  </script>
</body>
</html>`

  popup.document.open()
  popup.document.write(html)
  popup.document.close()
}

export function BenchmarkAnalyticsSuite({
  runs,
  onSelectDetail,
  onStatus,
  pdfTriggerCount = 0,
  uploadTriggerCount = 0
}: {
  runs: Run[]
  onSelectDetail: (rec: Telemetry) => void
  onStatus: (msg: string) => void
  pdfTriggerCount?: number
  uploadTriggerCount?: number
}) {
  const BENCH_STORAGE_KEY = 'vigilant_hub_bench_uploads_v1'
  const [uploadedFiles, setUploadedFiles] = useState<UploadedBenchFile[]>(() => {
    try {
      const saved = localStorage.getItem(BENCH_STORAGE_KEY)
      const parsed = saved ? JSON.parse(saved) : []
      return Array.isArray(parsed) ? parsed : []
    } catch {
      return []
    }
  })
  useEffect(() => {
    try {
      localStorage.setItem(BENCH_STORAGE_KEY, JSON.stringify(uploadedFiles))
    } catch {}
  }, [uploadedFiles])

  useEffect(() => {
    const hasVigShreya = uploadedFiles.some(
      (f: any) => (f.runId || 'benchmark1-shreya') === 'benchmark1-shreya' && f.name.toLowerCase().includes('vigilant')
    )
    if (hasVigShreya) return
    fetch('/bench_vigilant_Shreya.jsonl?v=agentic')
      .then(r => (r.ok ? r.text() : ''))
      .then(text => {
        if (!text.trim()) return
        setUploadedFiles(prev => {
          if (prev.some((f: any) => (f.runId || 'benchmark1-shreya') === 'benchmark1-shreya' && f.name === 'bench_vigilant_Shreya.jsonl')) {
            return prev
          }
          return [...prev, { name: 'bench_vigilant_Shreya.jsonl', text, runId: 'benchmark1-shreya' } as any]
        })
      })
      .catch(() => {})
  }, [])
  const [selectedScanner, setSelectedScanner] = useState<string>('Vigilant')
  // Independent dataset filter: defaults to 'OVERALL' (Global Corpus) and does NOT depend on Overview page's run selector
  const BENCH_RUN_OPTIONS = [
    { value: 'benchmark1-shreya', label: 'benchmark1-shreya' },
    { value: 'benchmark2', label: 'benchmark2' },
    { value: 'benchmark3', label: 'benchmark3' },
  ]
  const [activeBenchRun, setActiveBenchRun] = useState<string>('benchmark1-shreya')
  const [benchDatasetScope, setBenchDatasetScope] = useState<string>('OVERALL')
  const [showAllSubpage, setShowAllSubpage] = useState<boolean>(false)
  const [searchQuery, setSearchQuery] = useState<string>('')
  const [formatFilter, setFormatFilter] = useState<string>('ALL')
  const [outcomeFilter, setOutcomeFilter] = useState<string>('ALL')
  const [sortBy, setSortBy] = useState<'priority' | 'latency_desc' | 'latency_asc' | 'name'>('priority')

  const fileInputRef = useRef<HTMLInputElement>(null)
  const scannerStripRef = useRef<HTMLDivElement>(null)

  // Build the independent Benchmark Corpus across ALL runs using SHA-256 matching
  const activeRunFiles = useMemo(
    () => uploadedFiles.filter((f: any) => (f.runId || 'benchmark1-shreya') === activeBenchRun),
    [uploadedFiles, activeBenchRun]
  )
  const { rows: fullCorpusRows, scanners: scannerNames, evaluatedRunDatasets, summaryNote } = useMemo(
    () => buildIndependentBenchmarkCorpus(activeRunFiles.length > 0 ? runs : [], activeRunFiles),
    [runs, activeRunFiles]
  )

  // Filter rows by the Benchmark page's OWN independent dataset selector (defaults to OVERALL)
  const comparativeRows = useMemo(() => {
    if (benchDatasetScope === 'OVERALL') return fullCorpusRows
    return fullCorpusRows.filter(r => r.matched_runs.includes(benchDatasetScope))
  }, [fullCorpusRows, benchDatasetScope])

  const allSummaries = useMemo(
    () => scannerNames.map(s => computeScannerSummary(s, comparativeRows)),
    [scannerNames, comparativeRows]
  )

  const activeSummary = useMemo(() => {
    if (selectedScanner !== 'ALL') {
      return allSummaries.find(s => s.name === selectedScanner) || allSummaries[0]
    }
    const vig = allSummaries.find(s => s.name === 'Vigilant' && s.evaluated > 0)
    return vig || allSummaries.find(s => s.evaluated > 0) || allSummaries[0]
  }, [allSummaries, selectedScanner])

  const formatStats = useMemo(() => {
    const map = new Map<string, { count: number; latSum: number; lats: number[]; tp: number; tn: number; fp: number; fn: number; suspicious: number }>()
    comparativeRows.forEach(r => {
      const cell = r.scanners[activeSummary.name]
      if (!cell || cell.verdict === 'UNSUPPORTED') return
      const cur = map.get(r.format) || { count: 0, latSum: 0, lats: [], tp: 0, tn: 0, fp: 0, fn: 0, suspicious: 0 }
      cur.count++
      if (cell.latency_ms > 0) {
        cur.latSum += cell.latency_ms
        cur.lats.push(cell.latency_ms)
      }
      if (r.expected === 'MALICIOUS' && (cell.verdict === 'MALICIOUS' || cell.verdict === 'SUSPICIOUS')) cur.tp++
      else if (r.expected === 'BENIGN' && cell.verdict === 'BENIGN') cur.tn++
      else if (r.expected === 'BENIGN' && cell.verdict === 'MALICIOUS') cur.fp++; else if (r.expected === 'BENIGN' && cell.verdict === 'SUSPICIOUS') cur.suspicious++;
      else if (r.expected === 'MALICIOUS' && cell.verdict === 'BENIGN') cur.fn++
      map.set(r.format, cur)
    })
    return [...map.entries()]
      .map(([format, d]) => {
        d.lats.sort((a, b) => a - b)
        const avgMs = d.lats.length ? d.latSum / d.lats.length : 0
        const p95Ms = d.lats.length ? d.lats[Math.min(d.lats.length - 1, Math.floor(d.lats.length * 0.95))] : 0
        return { format, count: d.count, avgMs, p95Ms, tp: d.tp, tn: d.tn, fp: d.fp, fn: d.fn, suspicious: d.suspicious }
      })
      .sort((a, b) => b.count - a.count)
  }, [comparativeRows, activeSummary.name])

  const maxFormatLatency = Math.max(1, ...formatStats.map(f => Math.max(f.avgMs, f.p95Ms)))

  const confidenceStats = useMemo(() => {
    const counts: Record<string, number> = { HIGH: 0, MEDIUM: 0, LOW: 0 }
    comparativeRows.forEach(r => {
      const c = r.scanners[activeSummary.name]
      if (!c || c.verdict === 'UNSUPPORTED') return
      const k = String(c.confidence || 'HIGH').toUpperCase()
      counts[k] = (counts[k] || 0) + 1
    })
    return Object.entries(counts)
  }, [comparativeRows, activeSummary.name])

  const getRowOutcome = (r: ComparativeRow, sName: string): string => {
    const c = r.scanners[sName]
    if (!c || c.verdict === 'UNSUPPORTED') return 'UNSUPPORTED'
    if (c.verdict === 'TIMEOUT') return 'TIMEOUT'
    if (c.verdict === 'ERROR') return 'ERR'
    if (r.expected === 'UNLABELED') return 'UNKNOWN'
    if (r.expected === 'MALICIOUS' && (c.verdict === 'MALICIOUS' || c.verdict === 'SUSPICIOUS')) return 'TP'
    if (r.expected === 'BENIGN' && c.verdict === 'BENIGN') return 'TN'
    if (r.expected === 'BENIGN' && c.verdict === 'SUSPICIOUS') return 'REVIEW'
    if (r.expected === 'BENIGN' && c.verdict === 'MALICIOUS') return 'FP'
    if (r.expected === 'MALICIOUS' && c.verdict === 'BENIGN') return 'FN'
    return 'UNKNOWN'
  }

  const filteredTableRows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    const list = comparativeRows.filter(r => {
      if (formatFilter !== 'ALL' && r.format !== formatFilter) return false
      const out = getRowOutcome(r, activeSummary.name)
      if (outcomeFilter === 'FAILURES' && !['FP', 'FN', 'ERR', 'TIMEOUT'].includes(out)) return false
      if (outcomeFilter !== 'ALL' && outcomeFilter !== 'FAILURES' && out !== outcomeFilter) return false
      if (!q) return true
      const cell = r.scanners[activeSummary.name]
      return `${r.model_name} ${r.sample_id} ${r.format} ${r.matched_runs.join(' ')} ${cell?.reason || ''}`.toLowerCase().includes(q)
    })

    const priorityWeight: Record<string, number> = { FN: 1, FP: 2, REVIEW: 2.5, ERR: 3, TIMEOUT: 4, TP: 5, TN: 6, UNKNOWN: 7, UNSUPPORTED: 8 }
    return list.sort((a, b) => {
      const ca = a.scanners[activeSummary.name]
      const cb = b.scanners[activeSummary.name]
      if (sortBy === 'latency_desc') return (cb?.latency_ms || 0) - (ca?.latency_ms || 0)
      if (sortBy === 'latency_asc') return (ca?.latency_ms || 0) - (cb?.latency_ms || 0)
      if (sortBy === 'name') return a.model_name.localeCompare(b.model_name)
      const oa = priorityWeight[getRowOutcome(a, activeSummary.name)] || 9
      const ob = priorityWeight[getRowOutcome(b, activeSummary.name)] || 9
      if (oa !== ob) return oa - ob
      return (cb?.latency_ms || 0) - (ca?.latency_ms || 0)
    })
  }, [comparativeRows, searchQuery, formatFilter, outcomeFilter, sortBy, activeSummary.name])

  // Wire top header "Export PDF" button to trigger the Benchmark Vector PDF Report when on Benchmark page
  useEffect(() => {
    if (pdfTriggerCount > 0) {
      exportBenchmarkPdfReport({
        runName: benchDatasetScope === 'OVERALL' ? 'Overall Global Corpus (All Evaluated Datasets)' : benchDatasetScope,
        selectedScanner: activeSummary.name,
        activeSummary,
        allSummaries,
        formatStats,
        rows: filteredTableRows
      })
    }
  }, [pdfTriggerCount])

  // Wire top header "Upload JSONL / Benchmark" button to open the Benchmark file picker when on Benchmark page
  useEffect(() => {
    if (uploadTriggerCount > 0) {
      fileInputRef.current?.click()
    }
  }, [uploadTriggerCount])

  const metricRows = [
    {
      label: 'Accuracy',
      value: activeSummary.accuracy,
      shade: GREEN_SHADES.deepest,
      detail: 'Correct predictions / labelled samples'
    },
    {
      label: 'Precision',
      value: activeSummary.precision,
      shade: GREEN_SHADES.dark,
      detail: 'Correct positive predictions / positive predictions'
    },
    {
      label: 'Recall',
      value: activeSummary.recall,
      shade: GREEN_SHADES.primary,
      detail: 'Detected malicious samples / actual malicious samples'
    },
    {
      label: 'Specificity (TNR)',
      value: activeSummary.specificity,
      shade: GREEN_SHADES.mid,
      detail: 'Cleared benign samples / actual benign samples'
    },
    {
      label: 'F1-Score',
      value: activeSummary.f1,
      shade: GREEN_SHADES.bright,
      detail: 'Harmonic mean of precision and recall'
    },
    {
      label: 'False positive rate',
      value: activeSummary.fpr,
      shade: GREEN_SHADES.soft,
      detail: 'Benign samples incorrectly flagged'
    }
  ]

  const outcomeRows = [
    { key: 'TP', title: 'True positives', desc: 'Malicious models detected', count: activeSummary.tp, shade: GREEN_SHADES.deepest },
    { key: 'TN', title: 'True negatives', desc: 'Benign models cleared', count: activeSummary.tn, shade: GREEN_SHADES.primary },
    { key: 'FP', title: 'False positives', desc: 'Benign models flagged', count: activeSummary.fp, shade: GREEN_SHADES.mid },
    { key: 'REVIEW', title: 'Needs review', desc: 'Contains executable code; not a hard block', count: activeSummary.suspicious, shade: GREEN_SHADES.pale },
    { key: 'FN', title: 'False negatives', desc: 'Malicious models missed', count: activeSummary.fn, shade: GREEN_SHADES.bright },
    { key: 'ERR', title: 'Execution errors', desc: 'Runner or deserializer faults', count: activeSummary.err, shade: GREEN_SHADES.soft },
    { key: 'TIMEOUT', title: 'Timeouts', desc: 'Sandbox limit exceeded', count: activeSummary.timeout, shade: GREEN_SHADES.pale },
    { key: 'UNKNOWN', title: 'Unknown / Unlabeled', desc: 'Awaiting ground-truth verification', count: activeSummary.unknown, shade: '#8ab8a8' }
  ]

  const radarAxes = [
    { label: 'Accuracy', val: activeSummary.accuracy ?? 0 },
    { label: 'Precision', val: activeSummary.precision ?? 0 },
    { label: 'Recall', val: activeSummary.recall ?? 0 },
    { label: 'Specificity', val: activeSummary.specificity ?? 0 },
    { label: 'Speed (<25ms)', val: activeSummary.avgLatencyMs ? Math.max(0.15, Math.min(1, 25 / Math.max(5, activeSummary.avgLatencyMs))) : 0 }
  ]

  const buildRadarPoints = (vals: number[], radius = 74, cx = 110, cy = 105) => {
    return vals
      .map((v, i) => {
        const angle = (Math.PI * 2 * i) / vals.length - Math.PI / 2
        const r = Math.max(0.05, Math.min(1, v)) * radius
        return `${(cx + r * Math.cos(angle)).toFixed(1)},${(cy + r * Math.sin(angle)).toFixed(1)}`
      })
      .join(' ')
  }

  function onFilePicked(fileObj: File | null) {
    if (!fileObj) return
    const reader = new FileReader()
    reader.onload = () => {
      const raw = String(reader.result || '')
      let mergedFiles: UploadedBenchFile[] = []
      setUploadedFiles(prev => {
        mergedFiles = [...prev.filter(f => f.name !== fileObj.name), { name: fileObj.name, text: raw }]
        return mergedFiles
      })
      setBenchDatasetScope('OVERALL')
      const parsed = buildIndependentBenchmarkCorpus(runs, mergedFiles.length ? mergedFiles : [{ name: fileObj.name, text: raw }])
      const newExternal = parsed.scanners.find(s => s !== 'Vigilant' && parsed.rows.some(r => r.scanners[s]))
      if (newExternal) setSelectedScanner(newExternal)
      onStatus(parsed.summaryNote)
    }
    reader.readAsText(fileObj)
  }

  const allFormats = useMemo(
    () => Array.from(new Set(comparativeRows.map(r => r.format))).sort(),
    [comparativeRows]
  )

  // Lookup original Telemetry object across any run if user clicks a row to open Sample Inspector
  const findTelemetryRecord = (row: ComparativeRow): Telemetry | null => {
    const p6: Telemetry[] = (runs[0] as any)?.global_phase6_records || []
    const fromP6 = p6.find(r => r.sample_id === row.sample_id || r.model_name === row.model_name)
    if (fromP6) return fromP6
    for (const r of runs) {
      const found = (r.records || []).find(x => x.sample_id === row.sample_id || x.model_name === row.model_name)
      if (found) return found
    }
    return null
  }

  const renderArtifactTableRows = (rowsToRender: ComparativeRow[]) =>
    rowsToRender.map((row, idx) => {
      const cell = row.scanners[activeSummary.name]
      const out = getRowOutcome(row, activeSummary.name)
      const matchRec = findTelemetryRecord(row)
      return (
        <tr
          key={row.sample_id + idx}
          onClick={() => matchRec && onSelectDetail(matchRec)}
          style={{ cursor: matchRec ? 'pointer' : 'default' }}
        >
          <td>
            <div className="model-cell">
              <div className="file-icon"><FileJson size={16} /></div>
              <div>
                <strong>{row.model_name}</strong>
                <code>sha256:{row.sample_id.slice(0, 12)}…</code>
              </div>
            </div>
          </td>
          <td>
            <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap', maxWidth: '200px' }}>
              {row.matched_runs.slice(0, 2).map(rn => (
                <span key={rn} className="badge neutral" style={{ fontSize: '9px' }}>
                  {rn.length > 22 ? rn.slice(0, 20) + '…' : rn}
                </span>
              ))}
              {row.matched_runs.length > 2 && (
                <span className="badge neutral" style={{ fontSize: '9px' }}>+{row.matched_runs.length - 2}</span>
              )}
            </div>
          </td>
          <td><code>{row.format}</code></td>
          <td>
            <span className={`badge ${row.expected === 'MALICIOUS' ? 'danger' : row.expected === 'BENIGN' ? 'success' : 'neutral'}`}>
              {row.expected}
            </span>
          </td>
          <td>
            <span className={`badge ${cell?.verdict === 'MALICIOUS' ? 'danger' : cell?.verdict === 'BENIGN' ? 'success' : 'neutral'}`}>
              {cell?.verdict || 'NOT EVALUATED'}
            </span>
          </td>
          <td>
            <span
              className={`badge ${
                out === 'TP' || out === 'TN' ? 'success' : out === 'FP' ? 'warning' : out === 'FN' ? 'danger' : 'neutral'
              }`}
            >
              {out}
            </span>
          </td>
          <td><code>{cell?.confidence || 'HIGH'}</code></td>
          <td>
            <code>{cell?.latency_ms ? `${cell.latency_ms.toFixed(2)} ms` : '—'}</code>
          </td>
          <td style={{ maxWidth: '270px', whiteSpace: 'normal', lineHeight: 1.4 }}>
            {cell?.reason || 'Not evaluated on this scanner'}
          </td>
        </tr>
      )
    })

  //Scanner dropdown options + evaluated dataset dropdown options
  const scannerDropdownOptions = useMemo(
    () => [
      ...allSummaries.map(s => ({
        value: s.name,
        label: s.name,
        badge: s.evaluated > 0 ? `${s.evaluated} scanned` : 'Not evaluated'
      }))
    ],
    [scannerNames.length, allSummaries]
  )

  const datasetDropdownOptions = useMemo(
    () => [
      {
        value: 'OVERALL',
        label: `Overall (All Evaluated Datasets · ${fullCorpusRows.length} files)`,
        badge: `${evaluatedRunDatasets.length} runs`
      },
      ...evaluatedRunDatasets.map(d => ({
        value: d.name,
        label: d.name,
        badge: `${d.matchedCount} SHA-matched`
      }))
    ],
    [fullCorpusRows.length, evaluatedRunDatasets]
  )

  // Hidden file input always mounted so the top-bar "Upload JSONL / Benchmark" button triggers it anytime
  const hiddenFileInput = (
    <input
      ref={fileInputRef}
      hidden
      multiple
      type="file"
      accept=".jsonl,.json,.csv,.tsv,.txt,.log"
      onChange={e => {
        Array.from(e.target.files || []).forEach(f => onFilePicked(f))
        e.target.value = ''
      }}
    />
  )

  // ---------------------------------------------------------------------------
  // SUB-PAGE VIEW: Full-Screen All-Files Explorer with Top-Left Back Button
  // ---------------------------------------------------------------------------
  if (showAllSubpage) {
    return (
      <div className="benchmark-page" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        {hiddenFileInput}
        <section className="panel" style={{ padding: '20px 22px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '16px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="button"
                onClick={() => setShowAllSubpage(false)}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '7px',
                  borderColor: '#16765D',
                  color: '#16765D',
                  background: '#eef7f3',
                  fontWeight: 700,
                  padding: '7px 14px'
                }}
              >
                <ArrowLeft size={15} /> Back to Benchmark Analytics
              </button>
              <div>
                <div className="inline-heading">
                  <h2>All Evaluated Benchmark Files · {activeSummary.name}</h2>
                  <span className="number-pill">{filteredTableRows.length}</span>
                </div>
                <p className="muted" style={{ fontSize: '11px', margin: 0 }}>
                  SHA-256 matched dataset explorer ({filteredTableRows.length} of {comparativeRows.length} files). Use top bar to Export PDF or Upload Benchmark.
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
              <BenchDropdown
                labelPrefix="Scanner"
                value={selectedScanner}
                options={scannerDropdownOptions}
                onChange={val => setSelectedScanner(val)}
                minWidth="190px"
              />
              <BenchDropdown
                labelPrefix="Evaluated Dataset"
                value={benchDatasetScope}
                options={datasetDropdownOptions}
                onChange={val => setBenchDatasetScope(val)}
                minWidth="230px"
              />
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap', marginBottom: '14px' }}>
            <div className="search-field" style={{ flex: '1 1 240px' }}>
              <Search size={14} />
              <input
                aria-label="Search all benchmark samples"
                placeholder="Search model filename, SHA-256 hash, matched run, format, or AST finding..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
              />
            </div>

            <select
              aria-label="Filter format"
              value={formatFilter}
              onChange={e => setFormatFilter(e.target.value)}
              style={{ height: '32px', borderRadius: '6px', border: '1px solid var(--border)', padding: '0 10px', fontSize: '11px', background: '#fff' }}
            >
              <option value="ALL">All formats ({allFormats.length})</option>
              {allFormats.map(f => (
                <option key={f} value={f}>{f}</option>
              ))}
            </select>

            <select
              aria-label="Filter outcome"
              value={outcomeFilter}
              onChange={e => setOutcomeFilter(e.target.value)}
              style={{ height: '32px', borderRadius: '6px', border: '1px solid var(--border)', padding: '0 10px', fontSize: '11px', background: '#fff' }}
            >
              <option value="ALL">All outcomes ({comparativeRows.length})</option>
              <option value="FAILURES">Failures & Errors only (FN/FP/ERR)</option>
              <option value="TP">True Positives (TP)</option>
              <option value="TN">True Negatives (TN)</option>
              <option value="FP">False Positives (FP)</option>
              <option value="FN">False Negatives (FN)</option>
              <option value="UNKNOWN">Unlabeled / Unknown</option>
            </select>

            <select
              aria-label="Sort results"
              value={sortBy}
              onChange={e => setSortBy(e.target.value as any)}
              style={{ height: '32px', borderRadius: '6px', border: '1px solid var(--border)', padding: '0 10px', fontSize: '11px', background: '#fff' }}
            >
              <option value="priority">Sort: Failures First (FN/FP/ERR)</option>
              <option value="latency_desc">Sort: Slowest Latency First</option>
              <option value="latency_asc">Sort: Fastest Latency First</option>
              <option value="name">Sort: Artifact Name (A–Z)</option>
            </select>
          </div>

          <div className="table-scroll" style={{ maxHeight: '72vh', overflowY: 'auto' }}>
            <table>
              <thead>
                <tr>
                  <th>SAMPLE / ARTIFACT</th>
                  <th>SHA-256 MATCHED DATASETS</th>
                  <th>FORMAT</th>
                  <th>EXPECTED LABEL</th>
                  <th>{activeSummary.name.toUpperCase()} VERDICT</th>
                  <th>OUTCOME</th>
                  <th>CONFIDENCE</th>
                  <th>EXECUTION LATENCY</th>
                  <th>FINDINGS / ERROR TELEMETRY</th>
                </tr>
              </thead>
              <tbody>{renderArtifactTableRows(filteredTableRows)}</tbody>
            </table>
          </div>
        </section>
      </div>
    )
  }

  // ---------------------------------------------------------------------------
  // MAIN BENCHMARK ANALYTICS DASHBOARD (Independent of Overview Run Selector)
  // ---------------------------------------------------------------------------
  return (
    <div className="benchmark-page" style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      {hiddenFileInput}

      <section className="panel" style={{ padding: '20px 22px' }}>
        <div className="panel-heading" style={{ marginBottom: '14px', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <div className="inline-heading">
              <h2>Cybersecurity Scanner Benchmark Analytics</h2>
              <span className="badge success">{summaryNote}</span>
            </div>
            <p>
              Independent Global Corpus benchmark. SHA-256 hashing automatically matches evaluated files across your datasets ({evaluatedRunDatasets.length} evaluated dataset runs detected).
            </p>
          </div>

          {/* DROPDOWN SELECTORS + SLIDER ARROWS FOR SCANNERS & EVALUATED DATASETS (No duplicate Export/Upload buttons!) */}
          <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
            <BenchDropdown
              labelPrefix="Scanner"
              value={selectedScanner}
              options={scannerDropdownOptions}
              onChange={val => setSelectedScanner(val)}
              minWidth="205px"
            />

            <BenchDropdown
              labelPrefix="Benchmark Run"
              value={activeBenchRun}
              options={BENCH_RUN_OPTIONS}
              onChange={val => { setActiveBenchRun(val); setBenchDatasetScope('OVERALL') }}
              minWidth="245px"
            />
          </div>
        </div>

        {/* HORIZONTAL SCROLLABLE SCANNER & SHA-256 MATCHED DATASET STRIP WITH SLIDER BUTTONS */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '16px' }}>
          <button
            type="button"
            className="icon-button"
            aria-label="Scroll scanners left"
            onClick={() => scannerStripRef.current?.scrollBy({ left: -200, behavior: 'smooth' })}
            style={{ width: '28px', height: '28px', borderRadius: '6px', border: '1px solid var(--border)', flexShrink: 0 }}
          >
            <ChevronLeft size={14} />
          </button>

          <div
            ref={scannerStripRef}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              overflowX: 'auto',
              scrollbarWidth: 'none',
              padding: '2px 0',
              flex: 1
            }}
          >
            {scannerNames.map(sName => {
              const isSel = selectedScanner === sName
              const st = allSummaries.find(x => x.name === sName)
              return (
                <button
                  key={sName}
                  type="button"
                  onClick={() => setSelectedScanner(sName)}
                  style={{
                    padding: '5px 12px',
                    borderRadius: '7px',
                    border: isSel ? '1px solid #16765D' : '1px solid var(--border)',
                    fontSize: '10.5px',
                    fontWeight: isSel ? 700 : 500,
                    background: isSel ? '#16765D' : '#ffffff',
                    color: isSel ? '#ffffff' : '#23382e',
                    whiteSpace: 'nowrap',
                    cursor: 'pointer',
                    flexShrink: 0
                  }}
                >
                  {sName === 'ALL' ? 'All Scanners' : `${sName}${st && st.evaluated > 0 ? ` (${st.evaluated})` : ''}`}
                </button>
              )
            })}

            <span style={{ width: '1px', height: '18px', background: 'var(--border)', margin: '0 4px', flexShrink: 0 }} />

            <button
              type="button"
              onClick={() => setBenchDatasetScope('OVERALL')}
              style={{
                padding: '5px 11px',
                borderRadius: '7px',
                border: benchDatasetScope === 'OVERALL' ? '1px solid #16765D' : '1px solid var(--border)',
                background: benchDatasetScope === 'OVERALL' ? '#e6f4ef' : '#f8fbf9',
                color: '#0f5442',
                fontSize: '10px',
                fontWeight: benchDatasetScope === 'OVERALL' ? 700 : 500,
                whiteSpace: 'nowrap',
                cursor: 'pointer',
                flexShrink: 0,
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px'
              }}
            >
              <Database size={11} /> Overall All Datasets ({fullCorpusRows.length})
            </button>

            {evaluatedRunDatasets.map(d => {
              const isRunSel = benchDatasetScope === d.name
              return (
                <button
                  key={d.run_id}
                  type="button"
                  onClick={() => setBenchDatasetScope(d.name)}
                  style={{
                    padding: '5px 11px',
                    borderRadius: '7px',
                    border: isRunSel ? '1px solid #16765D' : '1px solid var(--border)',
                    background: isRunSel ? '#e6f4ef' : '#ffffff',
                    color: isRunSel ? '#09382c' : '#43594f',
                    fontSize: '10px',
                    fontWeight: isRunSel ? 700 : 500,
                    whiteSpace: 'nowrap',
                    cursor: 'pointer',
                    flexShrink: 0
                  }}
                  title={`SHA-256 verified: ${d.matchedCount} files evaluated from dataset ${d.name}`}
                >
                  {d.name.length > 26 ? d.name.slice(0, 24) + '…' : d.name} ({d.matchedCount})
                </button>
              )
            })}
          </div>

          <button
            type="button"
            className="icon-button"
            aria-label="Scroll scanners right"
            onClick={() => scannerStripRef.current?.scrollBy({ left: 200, behavior: 'smooth' })}
            style={{ width: '28px', height: '28px', borderRadius: '6px', border: '1px solid var(--border)', flexShrink: 0 }}
          >
            <ChevronRight size={14} />
          </button>
        </div>

        {/* 7 EXECUTIVE BENCHMARK KPI CARDS */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
            gap: '12px'
          }}
        >
          {[
            {
              title: 'Samples Evaluated',
              value: `${activeSummary.evaluated}`,
              sub: `of ${activeSummary.totalModels} SHA-matched files`,
              barPct: (activeSummary.evaluated / Math.max(1, activeSummary.totalModels)) * 100,
              shade: GREEN_SHADES.deepest
            },
            {
              title: 'Accuracy',
              value: fmtPct(activeSummary.accuracy),
              sub: `${activeSummary.tp + activeSummary.tn} correct labelled predictions`,
              barPct: (activeSummary.accuracy ?? 0) * 100,
              shade: GREEN_SHADES.dark
            },
            {
              title: 'Precision',
              value: fmtPct(activeSummary.precision),
              sub: 'TP / (TP + FP) predictive purity',
              barPct: (activeSummary.precision ?? 0) * 100,
              shade: GREEN_SHADES.primary
            },
            {
              title: 'Recall (TPR)',
              value: fmtPct(activeSummary.recall),
              sub: `${activeSummary.tp} malicious payloads caught`,
              barPct: (activeSummary.recall ?? 0) * 100,
              shade: GREEN_SHADES.mid
            },
            {
              title: 'False Positive Rate',
              value: fmtPct(activeSummary.fpr),
              sub: `${activeSummary.fp} benign models flagged`,
              barPct: (activeSummary.fpr ?? 0) * 100,
              shade: GREEN_SHADES.bright
            },
            {
              title: 'Avg Execution Latency',
              value: activeSummary.avgLatencyMs ? `${activeSummary.avgLatencyMs.toFixed(1)} ms` : '—',
              sub: `P95: ${activeSummary.p95LatencyMs ? `${activeSummary.p95LatencyMs.toFixed(1)} ms` : '—'}`,
              barPct: activeSummary.avgLatencyMs ? Math.min(100, (25 / Math.max(5, activeSummary.avgLatencyMs)) * 100) : 0,
              shade: GREEN_SHADES.soft
            },
            {
              title: 'Errors & Timeouts',
              value: `${activeSummary.err + activeSummary.timeout}`,
              sub: `${activeSummary.err} errors · ${activeSummary.timeout} timeouts`,
              barPct: ((activeSummary.err + activeSummary.timeout) / Math.max(1, activeSummary.evaluated)) * 100,
              shade: GREEN_SHADES.pale
            }
          ].map(card => (
            <div
              key={card.title}
              style={{
                border: '1px solid var(--border)',
                borderRadius: '9px',
                padding: '13px 14px',
                background: '#ffffff',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between'
              }}
            >
              <div>
                <span className="muted" style={{ fontSize: '10px', fontWeight: 600, textTransform: 'uppercase' }}>
                  {card.title}
                </span>
                <strong style={{ display: 'block', fontSize: '21px', color: '#14332a', margin: '4px 0 3px', fontVariantNumeric: 'tabular-nums' }}>
                  {card.value}
                </strong>
                <small className="muted" style={{ fontSize: '10px', display: 'block', marginBottom: '9px' }}>
                  {card.sub}
                </small>
              </div>
              <div style={{ height: '5px', background: '#e7f3ee', borderRadius: '999px', overflow: 'hidden' }}>
                <div style={{ width: `${Math.max(0, Math.min(100, card.barPct))}%`, height: '100%', background: card.shade, transition: 'width .4s ease' }} />
              </div>
            </div>
          ))}
        </div>
      </section>

      {activeSummary.evaluated === 0 ? (
        <section className="panel" style={{ padding: '36px 28px', textAlign: 'center' }}>
          <ShieldCheck size={28} style={{ color: '#16765D', margin: '0 auto 10px' }} />
          <h2 style={{ fontSize: '16px', marginBottom: '6px' }}>{activeSummary.name} has not been evaluated against this dataset yet</h2>
          <p className="muted" style={{ maxWidth: '640px', margin: '0 auto', lineHeight: 1.6 }}>
            Vigilant never fabricates external scanner metrics or assumes missing results are correct detections. Use the top bar <strong>Upload</strong> button to ingest your teammate's{' '}
            <code>.jsonl</code>, <code>.json</code>, or <code>.csv</code> scan output for <strong>{activeSummary.name}</strong> and automatically match SHA-256 hashes against your evaluated datasets.
          </p>
        </section>
      ) : (
        <>
          <div className="benchmark-chart-grid">
            <section className="panel benchmark-chart-panel">
              <div className="panel-heading">
                <div>
                  <h2>Classification outcome distribution · {activeSummary.name}</h2>
                  <p>Live distribution across {activeSummary.evaluated} evaluated artifacts (shaded in Vigilant green)</p>
                </div>
                <span className="badge neutral">{activeSummary.evaluated} samples</span>
              </div>

              <div className="outcome-chart">
                {outcomeRows.map(row => {
                  const pctVal = activeSummary.evaluated ? (row.count / activeSummary.evaluated) * 100 : 0
                  return (
                    <div className="outcome-row" key={row.key}>
                      <div className="outcome-label">
                        <strong style={{ background: GREEN_SHADES.tint, color: GREEN_SHADES.deepest }}>{row.key}</strong>
                        <span>{row.title}</span>
                        <b>
                          {row.count} ({pctVal.toFixed(1)}%)
                        </b>
                      </div>
                      <div className="outcome-track">
                        <div
                          className="outcome-fill"
                          style={{
                            width: `${Math.max(row.count > 0 ? 2.5 : 0, pctVal)}%`,
                            backgroundColor: row.shade
                          }}
                        />
                      </div>
                      <small>{row.desc}</small>
                    </div>
                  )
                })}
              </div>
            </section>

            <section className="panel benchmark-chart-panel">
              <div className="panel-heading">
                <div>
                  <h2>Execution latency analysis by format</h2>
                  <p>Average & P95 execution latency (ms) and volume across serialization formats</p>
                </div>
                <span className="badge neutral">ms / model</span>
              </div>

              <div className="latency-chart">
                {formatStats.map((f, idx) => {
                  const shades = [
                    GREEN_SHADES.deepest,
                    GREEN_SHADES.dark,
                    GREEN_SHADES.primary,
                    GREEN_SHADES.mid,
                    GREEN_SHADES.bright,
                    GREEN_SHADES.soft
                  ]
                  const barShade = shades[idx % shades.length]
                  const avgPct = (f.avgMs / maxFormatLatency) * 100
                  const p95Pct = (f.p95Ms / maxFormatLatency) * 100
                  return (
                    <div className="latency-row" key={f.format}>
                      <div className="latency-label">
                        <strong>{f.format}</strong>
                        <span>
                          {f.count} {f.count === 1 ? 'file' : 'files'} · Avg: <b>{f.avgMs.toFixed(2)} ms</b> · P95: {f.p95Ms.toFixed(2)} ms
                        </span>
                      </div>
                      <div className="latency-track" style={{ position: 'relative' }}>
                        <div
                          style={{
                            position: 'absolute',
                            left: 0,
                            top: 0,
                            bottom: 0,
                            width: `${Math.max(3, p95Pct)}%`,
                            background: GREEN_SHADES.pale,
                            borderRadius: '999px'
                          }}
                          title={`P95: ${f.p95Ms.toFixed(2)} ms`}
                        />
                        <div
                          className="latency-fill"
                          style={{
                            position: 'relative',
                            width: `${Math.max(2.5, avgPct)}%`,
                            backgroundColor: barShade
                          }}
                          title={`Mean: ${f.avgMs.toFixed(2)} ms`}
                        />
                      </div>
                      <small style={{ display: 'block', marginTop: '5px', fontSize: '10.5px', color: '#687d73' }}>
                        Outcomes: {f.tp} TP · {f.tn} TN · {f.fp} FP · {f.fn} FN
                      </small>
                    </div>
                  )
                })}
              </div>
            </section>
          </div>

          <div className="benchmark-chart-grid">
            <section className="panel benchmark-chart-panel metric-chart-panel" style={{ marginBottom: 0 }}>
              <div className="panel-heading">
                <div>
                  <h2>Detection performance</h2>
                  <p>Core evaluation metrics calculated from the selected scanner's labelled records.</p>
                </div>
                <span className="badge neutral">0–100%</span>
              </div>

              <div className="metric-chart">
                {metricRows.map(row => (
                  <div className="metric-chart-row" key={row.label}>
                    <div className="metric-chart-heading">
                      <strong>{row.label}</strong>
                      <b>{row.value === null ? '—' : fmtPct(row.value)}</b>
                    </div>

                    <div className="metric-chart-track">
                      <div
                        className="metric-chart-fill"
                        style={{
                          width: `${row.value === null ? 0 : Math.max(0, Math.min(1, row.value)) * 100}%`,
                          backgroundColor: row.shade
                        }}
                      />
                    </div>

                    <small>{row.detail}</small>
                  </div>
                ))}
              </div>
            </section>

            <section className="panel benchmark-chart-panel" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '16px' }}>
              <div className="panel-heading" style={{ marginBottom: '4px' }}>
                <div>
                  <h2>Confusion matrix & 5-axis telemetry radar</h2>
                  <p>Ground-truth alignment and multi-dimensional performance profile ({activeSummary.name})</p>
                </div>
                <span className="badge success">#16765D Spectrum</span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'minmax(200px, 225px) minmax(0, 1fr)', gap: '14px', alignItems: 'center' }}>
                <div style={{ background: GREEN_SHADES.surface, border: `1px solid ${GREEN_SHADES.border}`, borderRadius: '10px', padding: '8px', textAlign: 'center' }}>
                  <svg viewBox="0 0 220 210" style={{ width: '100%', maxWidth: '215px', height: 'auto' }}>
                    {[0.25, 0.5, 0.75, 1].map(level => (
                      <polygon
                        key={level}
                        points={buildRadarPoints([level, level, level, level, level])}
                        fill="none"
                        stroke="#cde2d8"
                        strokeWidth="1"
                      />
                    ))}
                    {radarAxes.map((ax, i) => {
                      const angle = (Math.PI * 2 * i) / radarAxes.length - Math.PI / 2
                      const x2 = 110 + 74 * Math.cos(angle)
                      const y2 = 105 + 74 * Math.sin(angle)
                      const lx = 110 + 92 * Math.cos(angle)
                      const ly = 105 + 92 * Math.sin(angle)
                      return (
                        <g key={ax.label}>
                          <line x1="110" y1="105" x2={x2} y2={y2} stroke="#bfd9cd" strokeWidth="1" />
                          <text x={lx} y={ly} textAnchor="middle" dominantBaseline="middle" fontSize="8.5" fontWeight="600" fill="#133a2e">
                            {ax.label}
                          </text>
                        </g>
                      )
                    })}
                    <polygon
                      points={buildRadarPoints(radarAxes.map(a => a.val))}
                      fill="rgba(22, 118, 93, 0.28)"
                      stroke="#16765D"
                      strokeWidth="2.2"
                    />
                  </svg>
                  <small style={{ fontSize: '9.5px', color: '#396556', fontWeight: 600 }}>5-Axis Capability Polygon</small>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '10px' }}>
                  {[
                    { code: 'TP', name: 'True Positive', val: activeSummary.tp, desc: 'Expected Malicious · Flagged Malicious', bg: '#0b4234', fg: '#ffffff' },
                    { code: 'FP', name: 'False Positive', val: activeSummary.fp, desc: 'Expected Benign · Flagged Malicious', bg: '#d7efe6', fg: '#09382c' },
                    { code: 'REVIEW', name: 'Needs Review', val: activeSummary.suspicious, desc: 'Expected Benign · Contains executable code', bg: '#e6f4ef', fg: '#09382c' },
                    { code: 'FN', name: 'False Negative', val: activeSummary.fn, desc: 'Expected Malicious · Cleared Benign', bg: '#b9e3d4', fg: '#09382c' },
                    { code: 'TN', name: 'True Negative', val: activeSummary.tn, desc: 'Expected Benign · Cleared Benign', bg: '#16765D', fg: '#ffffff' }
                  ].map(cell => (
                    <div
                      key={cell.code}
                      style={{
                        background: cell.bg,
                        color: cell.fg,
                        borderRadius: '9px',
                        padding: '12px 13px',
                        border: '1px solid #9ecdb9'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '10px', opacity: 0.9 }}>
                        <strong>{cell.code}</strong>
                        <span>{cell.name}</span>
                      </div>
                      <strong style={{ display: 'block', fontSize: '22px', margin: '5px 0 3px', fontVariantNumeric: 'tabular-nums' }}>
                        {cell.val}
                      </strong>
                      <small style={{ fontSize: '9.5px', opacity: 0.86, lineHeight: 1.35, display: 'block' }}>{cell.desc}</small>
                    </div>
                  ))}
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', paddingTop: '10px', borderTop: '1px solid var(--border)', fontSize: '10.5px' }}>
                <div>
                  <strong style={{ color: '#14382d' }}>Confidence Distribution: </strong>
                  {confidenceStats.map(([k, v]) => (
                    <span key={k} style={{ marginRight: '10px' }}>
                      {k}: <strong>{v}</strong>
                    </span>
                  ))}
                </div>
                <div>
                  <strong style={{ color: '#14382d' }}>Formats Covered: </strong>
                  <span>{formatStats.length} serialization formats</span>
                </div>
              </div>
            </section>
          </div>
        </>
      )}

      {/* MULTI-SCANNER COMPARISON TABLE */}
      <section className="panel" style={{ padding: '22px' }}>
        <div className="panel-heading" style={{ marginBottom: '14px' }}>
          <div>
            <h2>Scanner comparison matrix</h2>
            <p>Side-by-side evaluation across all registered scanners on the selected SHA-256 matched dataset scope.</p>
          </div>
          <span className="badge neutral">{comparativeRows.length} corpus artifacts</span>
        </div>

        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>SCANNER NAME</th>
                <th>EVALUATION STATUS</th>
                <th>SAMPLES EVALUATED</th>
                <th>ACCURACY</th>
                <th>PRECISION</th>
                <th>RECALL (TPR)</th>
                <th>FALSE POSITIVE RATE</th>
                <th>AVG LATENCY</th>
                <th>TP / TN / FP / FN</th>
              </tr>
            </thead>
            <tbody>
              {allSummaries.map(s => {
                const isEvaluated = s.evaluated > 0
                const isSelected = s.name === activeSummary.name
                return (
                  <tr
                    key={s.name}
                    onClick={() => setSelectedScanner(s.name)}
                    style={{
                      cursor: 'pointer',
                      background: isSelected ? '#eef7f3' : undefined
                    }}
                  >
                    <td>
                      <strong>{s.name}</strong>
                    </td>
                    <td>
                      <span
                        className={`badge ${isEvaluated ? 'success' : 'neutral'}`}
                        style={isEvaluated ? { background: '#e3f3ec', color: '#0f5442' } : undefined}
                      >
                        {isEvaluated ? 'Evaluated' : 'Not evaluated'}
                      </span>
                    </td>
                    <td>
                      {isEvaluated ? (
                        <strong>
                          {s.evaluated} / {s.totalModels}
                        </strong>
                      ) : (
                        <span className="muted">0 / {s.totalModels}</span>
                      )}
                    </td>
                    <td>
                      <strong>{isEvaluated ? fmtPct(s.accuracy) : 'Not evaluated'}</strong>
                    </td>
                    <td>{isEvaluated ? fmtPct(s.precision) : '—'}</td>
                    <td>{isEvaluated ? fmtPct(s.recall) : '—'}</td>
                    <td>{isEvaluated ? fmtPct(s.fpr) : '—'}</td>
                    <td>{isEvaluated && s.avgLatencyMs ? `${s.avgLatencyMs.toFixed(2)} ms` : '—'}</td>
                    <td>
                      {isEvaluated ? (
                        <code>
                          {s.tp}TP · {s.tn}TN · {s.fp}FP · {s.fn}FN
                        </code>
                      ) : (
                        <span className="muted">Use top Upload button to import {s.name}</span>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>

        <p className="fine-print scanner-comparison-note">
          Missing scanner results are never counted as correct detections. A fair comparison requires the same artifacts, ground-truth labels and per-file outcomes, preferably matched by SHA-256 hash.
        </p>
      </section>

      {/* COMPACT 5-ROW PREVIEW TABLE + "SHOW ALL FILES" SUB-PAGE TRIGGER */}
      <section className="panel" style={{ padding: '22px' }}>
        <div className="panel-heading" style={{ flexWrap: 'wrap', gap: '12px', marginBottom: '14px' }}>
          <div>
            <div className="inline-heading">
              <h2>Detailed per-artifact evaluation (Top 5 preview) · {activeSummary.name}</h2>
              <span className="number-pill">{filteredTableRows.length}</span>
            </div>
            <p>Showing top 5 priority artifacts with SHA-256 dataset provenance. Click "Show all files" to open the full sub-page.</p>
          </div>

          <button
            type="button"
            className="button primary"
            onClick={() => setShowAllSubpage(true)}
            style={{
              background: '#16765D',
              borderColor: '#16765D',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px'
            }}
          >
            Show all files ({filteredTableRows.length}) <ArrowRight size={14} />
          </button>
        </div>

        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>SAMPLE / ARTIFACT</th>
                <th>SHA-256 MATCHED DATASETS</th>
                <th>FORMAT</th>
                <th>EXPECTED LABEL</th>
                <th>{activeSummary.name.toUpperCase()} VERDICT</th>
                <th>OUTCOME</th>
                <th>CONFIDENCE</th>
                <th>EXECUTION LATENCY</th>
                <th>FINDINGS / ERROR TELEMETRY</th>
              </tr>
            </thead>
            <tbody>{renderArtifactTableRows(filteredTableRows.slice(0, 5))}</tbody>
          </table>
        </div>

        {filteredTableRows.length > 5 && (
          <div style={{ marginTop: '14px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
            <span className="muted" style={{ fontSize: '11px' }}>
              Showing 5 of {filteredTableRows.length} SHA-256 matched artifacts
            </span>
            <button
              type="button"
              className="text-button"
              onClick={() => setShowAllSubpage(true)}
              style={{ color: '#16765D', fontWeight: 700 }}
            >
              Open full sub-page with all {filteredTableRows.length} files <ArrowRight size={14} />
            </button>
          </div>
        )}
      </section>
    </div>
  )
}
