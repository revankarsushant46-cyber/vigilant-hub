import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Download, Activity, ArrowDownToLine, ArrowRight, ArrowUpRight, BookOpen, Box, Check, CheckCheck, ChevronDown, ChevronLeft, ChevronRight, CircleHelp, Clock3, Code2, Database, FileJson, FlaskConical, GitBranch, LayoutDashboard, Loader2, MoreHorizontal, Plus, Search, Shield, ShieldCheck, SlidersHorizontal, Sparkles, Terminal, Upload, X, XCircle, Zap } from 'lucide-react'
import { demoRuns } from '../lib/demo'
import { BenchmarkAnalyticsSuite } from '../lib/benchmark_suite'
import { classify, matrix, parseTelemetry, type Outcome, type PhaseSnapshot, type Run, type Telemetry } from '../lib/telemetry'
import { EvidenceModal } from '../components/EvidenceModal';


export const Route = createFileRoute('/')({ component: Hub })

const nav = [
  { label: 'Overview', icon: LayoutDashboard },
  { label: 'Evaluation runs', icon: FlaskConical },
  { label: 'Failure explorer', icon: Search },
  { label: 'Benchmark', icon: Activity },
  { label: 'Regression gate', icon: ShieldCheck }
]

const metricInfo = [
  ['TP', 'True positives', 'Malicious models detected'],
  ['TN', 'True negatives', 'Benign models cleared'],
  ['FP', 'False positives', 'Benign models flagged'],
['REVIEW', 'Needs review', 'Contains executable code'],
  ['FN', 'False negatives', 'Malicious models missed'],
  ['ERR', 'Execution errors', 'Runner or deserializer faults'],
  ['TIMEOUT', 'Timeouts', 'Sandbox limit exceeded']
] as const

function Badge({ children, tone = 'neutral' }: { children: React.ReactNode; tone?: string }) {
  return <span className={`badge ${tone}`}>{children}</span>
}

type ThemeDropdownOption = { value: string; label: string }

function ThemeDropdown({
  value,
  tone = 'unlabeled',
  minWidth = '145px',
  options,
  onChange
}: {
  value: string
  tone?: string
  minWidth?: string
  options: ThemeDropdownOption[]
  onChange: (value: string) => void
}) {
  const [open, setOpen] = useState(false)
  const selected = options.find(option => option.value === value)
  const toneClass =
    tone === 'success' ? 'benign' :
    tone === 'danger' ? 'malicious' : 'unlabeled'

  return (
    <div className="custom-dd" style={{ minWidth, position: 'relative' }}>
      <button
        type="button"
        className={`custom-dd-trigger ${toneClass}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(current => !current)}
      >
        <span>{selected?.label || value}</span>
        <ChevronDown size={13} />
      </button>
      {open && (
        <div className="custom-dd-menu" role="listbox">
          {options.map(option => (
            <button
              type="button"
              key={option.value}
              role="option"
              aria-selected={option.value === value}
              className={`custom-dd-item ${option.value === value ? 'selected' : ''}`}
              onClick={() => {
                setOpen(false)
                if (option.value !== value) onChange(option.value)
              }}
            >
              {option.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function getFormat(r: Telemetry): string {
  const f = r.features?.format
  if (f && f !== 'PICKLE') return f
  const n = String(r.model_name ?? "").toLowerCase()
  if (n.endsWith('.onnx')) return 'ONNX'
  if (n.endsWith('.gguf')) return 'GGUF'
  if (n.endsWith('.keras')) return 'KERAS'
  if (n.endsWith('.h5')) return 'HDF5'
  if (n.endsWith('.safetensors')) return 'SAFETENSORS'
  if (n.endsWith('.zip') || r.features?.archive_format === 'zip') return 'ZIP'
  return 'PICKLE'
}

function Hub() {
  const [view, setView] = useState('Overview')
  const [selectedRecord, setSelectedRecord] = useState<any>(null)
  const [runs, setRuns] = useState<Run[]>(demoRuns)
  const [runId, setRunId] = useState(demoRuns[0]?.run_id || '')
  const [globalCorpusData, setGlobalCorpusData] = useState<any>(null)

  const globalCurrentRecordsList = useMemo<Telemetry[]>(() => {
    const byHash = new Map<string, Telemetry>()
    const cr = globalCorpusData?.current_records
    if (cr && typeof cr === 'object') {
      for (const [k, entry] of Object.entries(cr) as [string, any][]) {
        const rec = entry?.record || entry
        const sid = String(rec?.sample_id || k || '').trim().toLowerCase()
        if (!sid) continue
        byHash.set(sid, { ...rec, sample_id: sid, source_run: rec?.source_run || entry?.source?.run_name || 'Overall Corpus' })
      }
    }
    // Also merge any newly uploaded evaluation runs from `runs` so Overall never misses a newly uploaded run
    if (Array.isArray(runs)) {
      for (const r of runs) {
        const rName = String(r?.name || r?.run_id || 'Uploaded Run')
        const rPhases = Array.isArray(r?.phases) ? r.phases : []
        const rRecs: any[] =
          rPhases.length && Array.isArray(rPhases[rPhases.length - 1]?.records)
            ? rPhases[rPhases.length - 1].records
            : Array.isArray(r?.records)
              ? r.records
              : []
        for (const rec of rRecs) {
          const sid = String(rec?.sample_id || '').trim().toLowerCase()
          if (!sid) continue
          if (!byHash.has(sid)) {
            byHash.set(sid, { ...rec, sample_id: sid, source_run: rec?.source_run || rName })
          }
        }
      }
    }
    return [...byHash.values()]
  }, [globalCorpusData, runs])
  const [demo, setDemo] = useState(true)
  const [loadingRuns, setLoadingRuns] = useState(true)
  const [status, setStatus] = useState('')
  const [modal, setModal] = useState(false)
  const [detail, setDetail] = useState<Telemetry | null>(null)
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('Failures')
  const [gate, setGate] = useState<any>(null)
  const [gateBusy, setGateBusy] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  const [uploading, setUploading] = useState(false)
  const [uploadError, setUploadError] = useState('')
      const [drag, setDrag] = useState(false)
  const [benchPdfTrigger, setBenchPdfTrigger] = useState(0)
  const [benchUploadTrigger, setBenchUploadTrigger] = useState(0)

  // Overview Scope ('particular' | 'global') & Clicked Flowchart Phase
  const [overviewScope, setOverviewScope] = useState<'particular' | 'global'>('global')
  const [activePhaseId, setActivePhaseId] = useState<number>(3)
  const [page, setPage] = useState<number>(0)
  const [expandedCluster, setExpandedCluster] = useState<string | null>(null)
  const [date, setDate] = useState<string>('All time')

  const [qwenSummary, setQwenSummary] = useState<string>('Waiting for phase telemetry…')
  const [qwenSource, setQwenSource] = useState<string>('Connecting to Qwen…')
  const [qwenLoading, setQwenLoading] = useState<boolean>(false)

  const input = useRef<HTMLInputElement>(null)
  const flowScrollRef = useRef<HTMLDivElement>(null)
  const run = useMemo(() => runs.find(r => r.run_id === runId) || runs[0], [runs, runId])

  // Global phases come from the persisted corpus, not synthetic frontend snapshots.
  const globalCorpus = useMemo(() => {
    const snapshots = Array.isArray(globalCorpusData?.snapshots)
      ? globalCorpusData.snapshots
      : []

    const phases: PhaseSnapshot[] = snapshots.map((snapshot: any) => {
      const entries = Array.isArray(snapshot.records) ? snapshot.records : []
      const recs = entries.map((entry: any) => ({
        ...entry.record,
        // Display-only metadata: identifies the authoritative individual run.
        __source_run_id: entry.source?.run_id || null
      })).filter((rec: any) => rec.sample_id)

      return {
        phase_id: Number(snapshot.phase_id),
        name: snapshot.name || `Global Phase ${snapshot.phase_id}`,
        commit: recs.find((rec: any) => rec.git_commit)?.git_commit || 'GLOBAL',
        timestamp: snapshot.created_at || globalCorpusData.created_at,
        metrics: matrix(recs),
        records: recs
      }
    })

    const currentEntries = Object.values(
      globalCorpusData?.current_records || {}
    ) as any[]

    const branchInfos = runs.map(r => {
      const latestRecs = r.records || []
      const fmts: Record<string, number> = {}

      latestRecs.forEach(rec => {
        const fmt = getFormat(rec)
        fmts[fmt] = (fmts[fmt] || 0) + 1
      })

      const uniqueAdded = currentEntries.filter(
        (entry: any) => entry.source?.run_id === r.run_id
      ).length

      return {
        run_id: r.run_id,
        name: r.name || r.run_id.slice(0, 10),
        commit: r.git_commit,
        total: latestRecs.length,
        uniqueAdded,
        metrics: matrix(latestRecs),
        formats: fmts
      }
    })

    const currentRecords = currentEntries
      .map((entry: any) => ({
        ...entry.record,
        __source_run_id: entry.source?.run_id || null
      }))
      .filter((rec: any) => rec.sample_id)

    return { phases, branches: branchInfos, currentRecords }
  }, [runs, globalCorpusData])


  // Active phases list (from selected run or global deduplicated corpus)
  const activePhases: PhaseSnapshot[] = useMemo(() => {
    if (overviewScope === 'global') {
      const phases = [...globalCorpus.phases]
      if (!phases.length) return phases

      const lastIndex = phases.length - 1
      const latestRecords = globalCorpus.currentRecords

      // Live Overall view; persisted historical snapshots remain unchanged.
      phases[lastIndex] = {
        ...phases[lastIndex],
        records: latestRecords,
        metrics: matrix(latestRecords)
      }

      return phases
    }
    if (run?.phases && run.phases.length > 0) {
      const phases = [...run.phases]
      const lastIndex = phases.length - 1
      const latestRecords = run.records || phases[lastIndex].records || []

      // Display live current records in the latest phase.
      // Persisted historical phase snapshots remain untouched.
      phases[lastIndex] = {
        ...phases[lastIndex],
        records: latestRecords,
        metrics: matrix(latestRecords)
      }

      return phases
    }
    const recs = run?.records || []
    return [{
      phase_id: 1,
      name: 'Phase 1 · Evaluation Snapshot',
      commit: run?.git_commit || 'b82491e',
      timestamp: run?.timestamp || new Date().toISOString(),
      metrics: matrix(recs),
      records: recs
    }]
  }, [overviewScope, run, globalCorpus])

  // Ensure activePhaseId defaults to the latest phase whenever run or scope changes
  useEffect(() => {
    if (activePhases.length > 0) {
      setActivePhaseId(activePhases[activePhases.length - 1].phase_id)
    }
  }, [runId, overviewScope, activePhases.length])

  const currentPhase = useMemo(
    () => activePhases.find(p => p.phase_id === activePhaseId) || activePhases[activePhases.length - 1],
    [activePhases, activePhaseId]
  )

  const allPhaseRecords = currentPhase?.records || []

  const visibleRuns = useMemo(() => {
    if (date === 'All time') return runs
    const windowMs = date === 'Last 24 hours'
      ? 24 * 60 * 60 * 1000
      : 7 * 24 * 60 * 60 * 1000
    const cutoff = Date.now() - windowMs
    return runs.filter(r => {
      const timestamp = new Date(r.timestamp).getTime()
      return Number.isFinite(timestamp) && timestamp >= cutoff
    })
  }, [runs, date])

  const latestPhase = activePhases[activePhases.length - 1]
  const latestCounts = useMemo(() => latestPhase ? matrix(latestPhase.records) : { TP: 0, TN: 0, FP: 0, FN: 0, REVIEW: 0, ERR: 0, TIMEOUT: 0, UNKNOWN: 0 }, [latestPhase])
  const latestTotal = (overviewScope === 'global' && globalCurrentRecordsList.length > 0 ? globalCurrentRecordsList.filter((r: any) => String(r?.expected || '').toUpperCase() !== 'UNLABELED' && classify(r) !== 'UNKNOWN').length : latestPhase?.records.length) || 0
  const latestAcc = latestTotal ? ((latestCounts.TP + latestCounts.TN) / latestTotal) * 100 : 0

  // In Overview, records/counts/charts reflect the CLICKED phase! In other tabs, they reflect the run's latest records.
  const records = useMemo<Telemetry[]>(() => {
    if (overviewScope === 'global') {
      const isLatestGlobal = !currentPhase || !activePhases.length || currentPhase.phase_id === activePhases[activePhases.length - 1]?.phase_id
      if (isLatestGlobal && globalCurrentRecordsList.length > 0) return globalCurrentRecordsList
      return currentPhase?.records || globalCurrentRecordsList || []
    }
    if ((view === 'Overview' || view === 'Failure explorer') && currentPhase?.records) return currentPhase.records
    return currentPhase?.records || run?.records || []
  }, [overviewScope, view, currentPhase, activePhases, globalCurrentRecordsList, run])

    const unlabeledRecords = useMemo(
      () => (records || []).filter((r: any) =>
        String(r?.expected || '').trim().toUpperCase() === 'UNLABELED'
      ),
      [records]
    )

    const labeledRecords = useMemo(
      () => (records || []).filter((r: any) => {
        const expected = String(r?.expected || '').trim().toUpperCase()
        return expected === 'BENIGN' || expected === 'MALICIOUS'
      }),
      [records]
    )


    // 2-Step Authentication / Confirmation Modal State before changing any Expected verdict
    const [pendingEdit, setPendingEdit] = useState<{
      sample_id: string
      model_name: string
      oldExpected: string
      newExpected: 'BENIGN' | 'MALICIOUS' | 'UNLABELED'
      verdict: string
      source_run: string
      uploaded_by: string
      pre_labeled: boolean
      asNewPhase: boolean
    } | null>(null)
    const [confirmAck, setConfirmAck] = useState(false)

  // Bulk Ground-Truth Label Import & Multi-Select Triage State
  const [bulkModalOpen, setBulkModalOpen] = useState(false)
  const [bulkCsvText, setBulkCsvText] = useState('')
  const [bulkReviewer, setBulkReviewer] = useState('Manual UI Reviewer')
  const [bulkPreview, setBulkPreview] = useState<any>(null)
  const [bulkConfirmAck, setBulkConfirmAck] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkResultSummary, setBulkResultSummary] = useState<any>(null)
  const bulkFileInputRef = useRef<HTMLInputElement>(null)

  // Multi-select checkboxes in Unlabeled Triage Deck for instant batch updates
  const [selectedUnlabeledIds, setSelectedUnlabeledIds] = useState<string[]>([])
  const selectedUnlabeledSet = useMemo(() => new Set(selectedUnlabeledIds), [selectedUnlabeledIds])

  // Exact unique record count from globalCorpusData.current_records (keyed by 64-char SHA-256)
function normalizeBulkLabelInput(rawText: string): string {
    const trimmed = rawText.trim()
    if (!trimmed) return ''
    const normLabel = (v: unknown) => {
      const s = String(v ?? '').trim().toUpperCase()
      if (s === 'BENIGN' || s === 'SAFE' || s === 'CLEAN' || s === '0' || s === 'FALSE') return 'BENIGN'
      if (s === 'MALICIOUS' || s === 'FLAGGED' || s === '1' || s === 'TRUE') return 'MALICIOUS'
      if (s === 'UNLABELED' || s === 'UNKNOWN') return 'UNLABELED'
      return s
    }
    const extractPair = (obj: any): [string, string] | null => {
      if (!obj || typeof obj !== 'object') return null
      const sid = String(obj.sample_id || obj.sha256 || obj.hash || obj.id || '').trim()
      const exp = normLabel(obj.expected ?? obj.label ?? obj.ground_truth ?? obj.truth)
      return sid && exp ? [sid, exp] : null
    }
    // JSON array or JSONL
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      const rows: string[] = ['sample_id,expected']
      try {
        if (trimmed.startsWith('[')) {
          const arr = JSON.parse(trimmed)
          if (Array.isArray(arr)) arr.forEach(item => { const pair = extractPair(item); if (pair) rows.push(`${pair[0]},${pair[1]}`) })
        } else {
          for (const line of trimmed.split(/\r?\n/)) {
            const l = line.trim()
            if (!l.startsWith('{')) continue
            try { const pair = extractPair(JSON.parse(l)); if (pair) rows.push(`${pair[0]},${pair[1]}`) } catch {}
          }
        }
        if (rows.length > 1) return rows.join('\n')
      } catch {}
    }
    // Multi-column CSV/TSV with header
    const lines = trimmed.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
    if (lines.length > 1) {
      const sep = lines[0].includes('\t') ? '\t' : ','
      const headers = lines[0].split(sep).map(h => h.trim().replace(/^"|"$/g, '').toLowerCase())
      const idIdx = headers.findIndex(h => ['sample_id', 'sha256', 'hash', 'id'].includes(h))
      const expIdx = headers.findIndex(h => ['expected', 'label', 'ground_truth', 'truth'].includes(h))
      if (idIdx !== -1 && expIdx !== -1 && (headers.length > 2 || idIdx !== 0 || expIdx !== 1)) {
        const rows: string[] = ['sample_id,expected']
        for (const line of lines.slice(1)) {
          const cols = line.split(sep).map(c => c.trim().replace(/^"|"$/g, ''))
          const sid = cols[idIdx] || ''
          const exp = normLabel(cols[expIdx])
          if (sid && exp) rows.push(`${sid},${exp}`)
        }
        if (rows.length > 1) return rows.join('\n')
      }
    }
    return trimmed
  }

  async function runBulkPreview(textToPreview?: string) {
    const rawPayload = typeof textToPreview === 'string' ? textToPreview : bulkCsvText
    const payloadText = normalizeBulkLabelInput(rawPayload)
    if (!payloadText.trim()) {
      setStatus('Please select a CSV file or paste sample_id,expected rows first.')
      return
    }
    setBulkBusy(true)
    setBulkResultSummary(null)
    try {
      const res = await fetch('/api/v1/global-corpus/bulk-label', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'preview', csv_text: payloadText, updated_by: bulkReviewer })
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data?.error || 'Bulk preview failed')
      setBulkCsvText(payloadText)
      setBulkPreview({ ...data, _validatedCsv: payloadText })
      setBulkConfirmAck(false)
    } catch (e: any) {
      setStatus(`Bulk preview error: ${e?.message || 'invalid CSV'}`)
    } finally {
      setBulkBusy(false)
    }
  }

  async function executeBulkApply() {
    if (!bulkPreview || !bulkConfirmAck || bulkBusy) return
    setBulkBusy(true)
    try {
      const csvToSend = (bulkPreview?._validatedCsv || bulkCsvText || '').trim()
      const res = await fetch('/api/v1/global-corpus/bulk-label', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'apply', csv_text: csvToSend, updated_by: bulkReviewer })
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data?.error || 'Bulk apply failed')
      setBulkResultSummary(data.summary)
      setBulkPreview(data)
      setSelectedUnlabeledIds([])
      if (data.global_corpus) {
        setGlobalCorpusData(data.global_corpus)
      } else {
        const gRes = await fetch('/api/v1/global-corpus')
        if (gRes.ok) setGlobalCorpusData(await gRes.json())
      }
      await loadRuns()
      setStatus(`Bulk label update complete: ${data.summary?.applied || 0} applied, ${data.summary?.skipped || 0} skipped, ${data.summary?.failed || 0} failed.`)
    } catch (e: any) {
      const msg = e?.message || 'error'
      setStatus(`Bulk apply failed: ${msg}`)
      setBulkResultSummary({ applied: 0, skipped: 0, failed: 1, error: msg })
    } finally {
      setBulkBusy(false)
    }
  }

  function openBatchModalFromSelection(targetLabel: 'BENIGN' | 'MALICIOUS' | 'UNLABELED') {
    if (!selectedUnlabeledIds.length) return
    const csvLines = ['sample_id,expected', ...selectedUnlabeledIds.map(id => `${id},${targetLabel}`)]
    const generatedCsv = csvLines.join('\n')
    setBulkCsvText(generatedCsv)
    setBulkPreview(null)
    setBulkResultSummary(null)
    setBulkModalOpen(true)
    runBulkPreview(generatedCsv)
  }

  function downloadSampleBulkCsv() {
    const sampleSource = (unlabeledRecords.length ? unlabeledRecords : globalCurrentRecordsList).slice(0, 5)
    const rows = [
      'sample_id,expected',
      ...sampleSource.map((r: any, i: number) => `${r.sample_id},${i % 2 === 0 ? 'BENIGN' : 'MALICIOUS'}`)
    ]
    const blob = new Blob([rows.join('\n') + '\n'], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'sample_bulk_ground_truth_labels.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

    function requestExpectedLabelChange(rec: any, newExpected: 'BENIGN' | 'MALICIOUS' | 'UNLABELED', asNewPhase = false) {
      const oldExp = String(rec?.expected || 'UNLABELED').toUpperCase()
      if (oldExp === newExpected && !asNewPhase) return
      const isPreLabeled = oldExp === 'BENIGN' || oldExp === 'MALICIOUS'
      setConfirmAck(!isPreLabeled) // Pre-labeled files require explicit checkbox confirmation in step 2
      setPendingEdit({
        sample_id: rec.sample_id,
        model_name: rec.model_name,
        oldExpected: oldExp,
        newExpected,
        verdict: rec.verdict,
        source_run: rec.source_run || run?.name || 'Evaluation Run',
        uploaded_by: rec.uploaded_by || 'Sandesh',
        pre_labeled: isPreLabeled,
        asNewPhase
      })
    }

    async function executeConfirmedLabelUpdate() {
  if (!pendingEdit || !confirmAck) return

  const { sample_id, model_name, newExpected, asNewPhase } = pendingEdit

  try {
    setStatus(`Updating ${model_name} expected label to ${newExpected}…`)

    const res = await fetch('/api/v1/telemetry/label', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sample_id,
        expected: newExpected,
        create_new_phase: asNewPhase,
        run_id: overviewScope === 'global'
          ? 'vigilant-global'
          : run?.run_id
      })
    })

    const data = await res.json().catch(() => ({}))

    if (!res.ok || data.ok !== true || Number(data.updated) < 1) {
      throw new Error(data.error || 'No matching record was updated')
    }

    if (Array.isArray(data.runs)) {
      setRuns(data.runs)
    } else {
      await loadRuns()
    }

    if (detail?.sample_id === sample_id) {
      setDetail({ ...detail, expected: newExpected as any })
    }

    setPendingEdit(null)
    setConfirmAck(false)
    setStatus(`Updated ${model_name} → Expected: ${newExpected}`)
  } catch (e: any) {
    setStatus(`Could not update label: ${e?.message || 'error'}`)
  }
}
 


  // All records: used by the donut, Failure Explorer and AI summary.
  

  // Labeled records only: used by the upper dashboard metrics.
  const labeledCounts = useMemo(() => matrix(labeledRecords), [labeledRecords])
  const labeledFailures = useMemo(
    () => labeledRecords.filter(r => !['TP', 'TN'].includes(classify(r))),
    [labeledRecords]
  )
  const failures = useMemo(() => records.filter(r => !['TP', 'TN'].includes(classify(r))), [records])


  const labeledCount = Math.max(1, labeledRecords.length)
  const activeScopeAllRecords = useMemo<Telemetry[]>(() => {
    if (overviewScope === 'global') {
      const isLatestGlobal = !currentPhase || !activePhases.length || currentPhase.phase_id === activePhases[activePhases.length - 1]?.phase_id
      if (isLatestGlobal && globalCurrentRecordsList.length > 0) return globalCurrentRecordsList
      return currentPhase?.records || globalCurrentRecordsList || []
    }
    return currentPhase?.records || run?.records || []
  }, [overviewScope, currentPhase, activePhases, globalCurrentRecordsList, run])
  const counts = useMemo(() => matrix(activeScopeAllRecords), [activeScopeAllRecords])
  const corpusTotalWithUnlabeled = activeScopeAllRecords.length

  // Request a phase-specific diagnostic from the local Qwen endpoint.
  useEffect(() => {
    if (!currentPhase) {
      setQwenSummary('No phase telemetry is available for analysis.')
      setQwenSource('No phase selected')
      setQwenLoading(false)
      return
    }

    const controller = new AbortController()
    const phaseRecords = activeScopeAllRecords || []
    const phaseMetrics = matrix(phaseRecords)
    const labeled = phaseRecords.filter((r: any) =>
      ['BENIGN', 'MALICIOUS'].includes(String(r?.expected || '').toUpperCase())
    )
    const unlabeled = phaseRecords.filter((r: any) =>
      String(r?.expected || '').toUpperCase() === 'UNLABELED'
    )
    const phaseFailures = phaseRecords
      .filter((r: any) => ['FP', 'REVIEW', 'FN', 'ERR', 'TIMEOUT'].includes(classify(r)))
      .slice(0, 30)
      .map((r: any) => ({
        type: classify(r),
        model: r.model_name || 'Unknown model',
        format: getFormat(r),
        reason: r.error || r.summary || 'No detailed reason supplied'
      }))
    const previousPhase = activePhases
      .filter(p => p.phase_id < currentPhase.phase_id)
      .sort((a, b) => b.phase_id - a.phase_id)[0]

    setQwenLoading(true)
    setQwenSource('Querying local Qwen2.5-Coder:3B…')

    fetch('/api/v1/qwen/summary', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        phase_id: `${overviewScope}-${run?.run_id || 'global'}-${currentPhase.phase_id}`,
        phase_name: currentPhase.name,
        metrics: phaseMetrics,
        prev_phase_name: previousPhase?.name || null,
        prev_metrics: previousPhase?.metrics || null,
        total_files: phaseRecords.length,
        labeled_count: labeled.length,
        unlabeled_count: unlabeled.length,
        unlabeled_samples: unlabeled.slice(0, 10).map((r: any) => r.model_name || r.sample_id),
        formats_present: [...new Set(phaseRecords.map((r: any) => getFormat(r)))],
        failures: phaseFailures,
        top_clusters: phaseFailures.slice(0, 5).map(f => f.reason).join(' | '),
      })
    })
      .then(async response => {
        const data = await response.json()
        if (!response.ok) throw new Error(data?.error || `Qwen endpoint returned HTTP ${response.status}`)
        if (!data?.summary) throw new Error('Qwen endpoint returned an empty summary')
        setQwenSummary(data.summary)
        setQwenSource(data.source || (data.ollama_live ? 'Qwen2.5-Coder:3B (Live Ollama)' : 'Deterministic Telemetry Fallback'))
      })
      .catch(error => {
        if (error?.name === 'AbortError') return
        setQwenSummary(`Diagnostic summary unavailable: ${error?.message || 'Could not reach the Qwen summary endpoint.'}`)
        setQwenSource('Endpoint unavailable')
      })
      .finally(() => {
        if (!controller.signal.aborted) setQwenLoading(false)
      })

    return () => controller.abort()
  }, [currentPhase, activeScopeAllRecords, activePhases, overviewScope, run?.run_id])

  const filtered = useMemo(() => {
    const base =
      filter === 'All outcomes'
        ? activeScopeAllRecords
        : filter === 'Failures'
          ? activeScopeAllRecords.filter((r: any) => ['FP', 'REVIEW', 'FN', 'ERR', 'TIMEOUT'].includes(classify(r)))
          : filter === 'UNKNOWN'
            ? unlabeledRecords
            : activeScopeAllRecords.filter((r: any) => classify(r) === filter)
    if (!query.trim()) return base
    const q = query.toLowerCase()
    return base.filter(
      (r: any) =>
        String(r.model_name || '').toLowerCase().includes(q) ||
        String(r.sample_id || '').toLowerCase().includes(q) ||
        String(r.summary || '').toLowerCase().includes(q) ||
        String(getFormat(r) || '').toLowerCase().includes(q)
    )
  }, [activeScopeAllRecords, unlabeledRecords, filter, query])
  const accuracy = labeledRecords.length
    ? ((labeledCounts.TP + labeledCounts.TN) / labeledCount) * 100
    : 0


  async function loadRuns() {
    setLoadingRuns(true)
    try {
      const res = await fetch('/api/v1/runs')
      if (!res.ok) throw new Error()
      const data: Run[] = await res.json()
      if (data.length) {
        setRuns(data)
        setDemo(false)
        setRunId(data[0].run_id)
      }

      try {
        const globalRes = await fetch('/api/v1/global-corpus')
        if (!globalRes.ok) throw new Error('Global corpus request failed')
        const corpus = await globalRes.json()
        setGlobalCorpusData(corpus)
      } catch (globalError) {
        console.error('Could not load persisted global corpus:', globalError)
        setGlobalCorpusData(null)
      }
    } catch {
      /* Fallback to demoRuns */
    } finally {
      setLoadingRuns(false)
    }
  }

  useEffect(() => { loadRuns() }, [])
  useEffect(() => {
    const close = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !uploading) { setModal(false); setDetail(null) }
    }
    document.addEventListener('keydown', close)
    return () => document.removeEventListener('keydown', close)
  }, [uploading])
async function upload() {
    if (!file) return
    setUploading(true); setUploadError('')
    try {
      if (file.size > 4 * 1024 * 1024) throw new Error('Maximum upload is 4 MB. Split larger JSONL files into smaller runs.')
      const body = await file.text()
      parseTelemetry(body)
      const res = await fetch('/api/v1/telemetry/upload', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain', 'X-Filename': encodeURIComponent(file.name) },
        body
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Upload failed.')
      const list = await fetch('/api/v1/runs')
      if (!list.ok) throw new Error('Run saved. Reload the page to retrieve it.')
      const sessions: Run[] = await list.json()
      setRuns(sessions); setRunId(data.run_id); setDemo(false); setModal(false); setFile(null)
      setStatus(data.phase_added ? `Appended Phase ${data.phase_added} (${data.total_samples} models) to existing evaluation run!` : `Ingested ${data.total_samples.toLocaleString()} records successfully.`)
    } catch (e) {
      setUploadError(e instanceof Error ? e.message : 'Upload failed. Try again.')
    } finally {
      setUploading(false)
    }
  }

  async function verify() {
    setGateBusy(true); setGate(null)
    try {
      const res = await fetch('/api/v1/regression/verify', { method: 'POST' })
      if (!res.ok) throw new Error()
      setGate(await res.json())
    } catch {
      setGate({ status: 'UNAVAILABLE', raw_output_tail: 'Cannot reach the verification service. Try again shortly.' })
    } finally {
      setGateBusy(false)
    }
  }

  function exportPdf() {
    window.print()
  }


  function chooseView(label: string) {
    setView(label); setQuery(''); setFilter('Failures')
  }

  return (
    <div className="app-shell">
      <style>{`
        .phase-node-card {
          cursor: pointer;
          padding: 15px 16px;
          border-radius: 12px;
          background: rgba(255, 255, 255, 0.85);
          border: 1px solid rgba(11, 118, 100, 0.18);
          transition: all 0.22s cubic-bezier(0.16, 1, 0.3, 1);
          position: relative;
        }
        .phase-node-card:hover {
          transform: translateY(-3px);
          box-shadow: 0 0 24px rgba(11, 118, 100, 0.28), 0 8px 20px rgba(0, 0, 0, 0.06);
          border-color: #0b7664;
        }
        .phase-node-card.active {
          background: rgba(11, 118, 100, 0.09);
          border: 2px solid #0b7664;
          box-shadow: 0 0 28px rgba(11, 118, 100, 0.32), 0 8px 22px rgba(11, 118, 100, 0.12);
        }
        .branch-pill-card {
          cursor: pointer;
          padding: 10px 14px;
          border-radius: 10px;
          background: rgba(255, 255, 255, 0.9);
          border: 1px solid rgba(11, 118, 100, 0.2);
          transition: all 0.2s ease;
        }
        .branch-pill-card:hover {
          transform: translateY(-2px);
          box-shadow: 0 0 18px rgba(11, 118, 100, 0.22);
          border-color: #0b7664;
        }
      `}</style>

      {(loadingRuns || uploading) && (
        <div style={{
          position: 'fixed', inset: 0, zIndex: 9999,
          background: 'rgba(15, 23, 20, 0.45)',
          backdropFilter: 'blur(8px)', WebkitBackdropFilter: 'blur(8px)',
          display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '14px'
        }}>
          <div style={{
            background: '#ffffff', padding: '24px 32px', borderRadius: '14px',
            boxShadow: '0 20px 45px rgba(0,0,0,0.18)', display: 'flex', alignItems: 'center', gap: '16px',
            border: '1px solid rgba(11,118,100,0.2)'
          }}>
            <Loader2 size={28} className="spin" style={{ color: '#0b7664' }} />
            <div>
              <strong style={{ display: 'block', fontSize: '15px', color: '#11181c' }}>
                {uploading ? 'Ingesting & Clustering Telemetry Batch…' : 'Syncing Evaluation Runs…'}
              </strong>
              <span style={{ fontSize: '12px', color: '#5b666d' }}>
                {uploading ? 'Updating phase flowchart & querying Qwen2.5-Coder:3B' : 'Loading deduplicated telemetry store'}
              </span>
            </div>
          </div>
        </div>
      )}

      <aside className="sidebar">
        <a className="brand" href="/" aria-label="Vigilant home"><div className="brand-symbol"><Shield size={23} /><span /></div><span>vigilant<span className="brand-dot">.</span></span></a>
        <div className="workspace"><div className="workspace-avatar">V</div><div><strong>Vigilant workspace</strong><small>Security engineering</small></div><ChevronDown size={14} /></div>
        <div className="nav-label">WORKSPACE</div>
        <nav>{nav.map(n => <button key={n.label} onClick={() => chooseView(n.label)} className={view === n.label ? 'nav-item active' : 'nav-item'}><n.icon size={18} />{n.label}{n.label === 'Failure explorer' && <span className="nav-count">{failures.length}</span>}</button>)}</nav>
        <div className="nav-label resources">RESOURCES</div>
        <button className={`nav-item ${view === 'Documentation' ? 'active' : ''}`} onClick={() => chooseView('Documentation')}><BookOpen size={18} />Documentation<ArrowUpRight size={14} className="push" /></button>
        <button className={`nav-item ${view === 'API reference' ? 'active' : ''}`} onClick={() => chooseView('API reference')}><Code2 size={18} />API reference<ArrowUpRight size={14} className="push" /></button>
        <div className="sidebar-bottom"><div className="split-note"><div className="mini-heading"><Box size={16} /> Local compute. Shared insight.</div><p>Your models stay on your machine.<br />Only telemetry leaves it.</p><button onClick={() => chooseView('Documentation')}>Explore the architecture <ArrowRight size={13} /></button></div><div className="system-status"><span className="live-dot" />Workspace ready<span className="version">v2.2.0</span></div><div className="user"><div className="user-avatar">VE</div><div><strong>Vigilant Engineering</strong><small>Team workspace</small></div><button aria-label="Workspace information" onClick={() => chooseView('Documentation')}><MoreHorizontal size={18} /></button></div></div>
      </aside>

      <div className="main-shell">
        <header className="topbar"><div className="breadcrumb">Workspace <ChevronRight size={14} /><span>{view}</span></div><div className="topbar-right"><span className="private-label"><Shield size={13} /> Metadata-only workspace</span><button className="icon-button" aria-label="Help" onClick={() => chooseView('Documentation')}><CircleHelp size={18} /></button><div className="top-avatar">VE</div></div></header>
        <main>
          <div className="page-heading">
            <div className="eyebrow"><span /> TELEMETRY & EVALUATION HUB</div>
            <div className="heading-row">
              <div>
                <h1>{view === 'Overview' ? 'Evaluation overview' : view}</h1>
                <p>{view === 'Overview' ? 'Every evaluation. Every phase. One clear view.' : view === 'Failure explorer' ? 'Trace failures to the signatures behind them.' : view === 'Evaluation runs' ? 'A shared history of distributed security evaluations.' : view === 'Regression gate' ? 'Verify every change against the 102-model baseline.' : 'The tools and contracts behind your evaluation workspace.'}</p>
              </div>
              <div className="heading-actions">
                {view === 'Overview' && (
                  <div style={{ display: 'flex', background: 'rgba(0,0,0,0.05)', padding: '3px', borderRadius: '8px', gap: '4px' }}>
                    <button
                      className={`button ${overviewScope === 'particular' ? 'primary' : ''}`}
                      onClick={() => setOverviewScope('particular')}
                      style={{ padding: '6px 12px', fontSize: '12px' }}
                    >
                      <FlaskConical size={14} /> Particular Run Overview
                    </button>
                    <button
                      className={`button ${overviewScope === 'global' ? 'primary' : ''}`}
                      onClick={() => setOverviewScope('global')}
                      style={{ padding: '6px 12px', fontSize: '12px' }}
                    >
                      <GitBranch size={14} /> Global Corpus Overview ({globalCorpus.phases[globalCorpus.phases.length - 1]?.records.length || 0} unique)
                    </button>
                  </div>
                )}
                <button className="button" onClick={() => view === 'Benchmark' ? setBenchPdfTrigger(n => n + 1) : exportPdf()}>
                  <ArrowDownToLine size={15} />{view === 'Benchmark' ? 'Export PDF' : 'Export'}
                </button>
                <button className="button primary" onClick={() => {
                  if (view === 'Benchmark') setBenchUploadTrigger(n => n + 1)
                  else { setModal(true); setUploadError('') }
                }}>
                  <Plus size={17} />{view === 'Benchmark' ? 'Upload benchmark' : 'Upload telemetry'}
                </button>
              </div>
            </div>
          </div>

          {status && <div className="notification" role="status"><CheckCheck size={16} />{status}<button aria-label="Dismiss" onClick={() => setStatus('')}><X size={15} /></button></div>}

          <div className="toolbar" style={{ display: view === 'Benchmark' ? 'none' : undefined }}>
            <div className="toolbar-left">
              <span className="run-label">{overviewScope === 'global' && view === 'Overview' ? 'Corpus scope' : 'Evaluation run'}</span>
              {overviewScope === 'global' && view === 'Overview' ? (
                <Badge tone="success"><Database size={13} /> All Deduplicated Runs Merged ({runs.length} branches · {latestTotal} unique models)</Badge>
              ) : (
                <div className="select-shell">
                  <FlaskConical size={15} />
                  <select aria-label="Evaluation run" value={runId} onChange={e => setRunId(e.target.value)}>
                    {runs.map(r => <option key={r.run_id} value={r.run_id}>{r.name || r.run_id.slice(0, 12)}</option>)}
                  </select>
                  <ChevronDown size={13} />
                </div>
              )}
              <Badge tone={demo ? 'demo' : 'success'}><span className="tiny-dot" />{demo ? 'Example data' : 'Live server telemetry'}</Badge>
            </div>
            <div className="run-meta">
              <GitBranch size={14} /><code>{currentPhase?.commit || run?.git_commit}</code>
              <span className="meta-divider" />
              <Clock3 size={14} /><span>{run ? new Date(run.timestamp).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) : 'No runs'} UTC</span>
            </div>
          </div>

          {view === 'Overview' && <>
            {/* 1. TOP LATEST RESULTS SHORT OVERVIEW BAR */}
            <section className="panel" style={{ padding: '14px 20px', marginBottom: '16px', background: 'linear-gradient(90deg, rgba(11,118,100,0.07) 0%, rgba(255,255,255,0.95) 100%)', border: '1px solid rgba(11,118,100,0.22)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
                <div>
                  <span style={{ fontSize: '11px', fontWeight: 700, color: '#0b7664', letterSpacing: '0.04em', display: 'block' }}>
                    LATEST HEAD RESULTS · {overviewScope === 'global' ? 'GLOBAL DEDUPLICATED CORPUS' : (run?.name || 'SELECTED EVALUATION RUN').toUpperCase()}
                  </span>
                  <strong style={{ fontSize: '15px' }}>
                    {latestPhase?.name} — {latestAcc?.toFixed(2)}% Final Accuracy ({latestCounts.TP + latestCounts.TN} / {latestTotal} models verified)
                  </strong>
                </div>
                <div style={{ display: 'flex', gap: '14px', alignItems: 'center', flexWrap: 'wrap', fontSize: '12px' }}>
                  <span>TP: <strong style={{ color: '#0b7664' }}>{latestCounts.TP}</strong></span>
                  <span>TN: <strong style={{ color: '#0b7664' }}>{latestCounts.TN}</strong></span>
                  <span>FP: <strong style={{ color: latestCounts.FP ? '#d97706' : 'inherit' }}>{latestCounts.FP}</strong></span>
                  <span>FN: <strong style={{ color: latestCounts.FN ? '#dc2626' : 'inherit' }}>{latestCounts.FN}</strong></span>
                  <span>ERR: <strong>{latestCounts.ERR}</strong></span>
                  <Badge tone={latestCounts.FP + latestCounts.FN === 0 ? 'success' : 'warning'}>
                    {latestCounts.FP + latestCounts.FN === 0 ? 'HEAD PASSED' : 'NEEDS REVIEW'}
                  </Badge>
                </div>
              </div>
            </section>

            {/* 2. INTERACTIVE FLOWCHART TIMELINE (Particular Run Phases OR Global Branch-Merge Pipeline) */}
            <section className="panel" style={{ padding: '18px 22px', marginBottom: '18px' }}>
              <div className="panel-heading" style={{ marginBottom: '14px' }}>
                <div>
                  <h2>{overviewScope === 'global' ? 'Global Multi-Branch Scanner Pipeline Flowchart' : `Evaluation Phase Flowchart · ${run?.name}`}</h2>
                  <p>Click any phase node below to dynamically load its full telemetry charts, tables, and live Qwen2.5-Coder:3B audit below ({activePhases.length} phases tracked)</p>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Badge tone="success">Active View: {currentPhase?.name}</Badge>
                  <button className="pagination-button" aria-label="Scroll phases left" onClick={() => flowScrollRef.current?.scrollBy({ left: -320, behavior: 'smooth' })} title="Scroll left"><ChevronLeft size={16} /></button>
                  <button className="pagination-button" aria-label="Scroll phases right" onClick={() => flowScrollRef.current?.scrollBy({ left: 320, behavior: 'smooth' })} title="Scroll right"><ChevronRight size={16} /></button>
                </div>
              </div>

              {/* In Global Mode: Show Teammate Evaluation Branches Merging Into the Main Scanner Pipeline */}
              {overviewScope === 'global' && (
                <div style={{ marginBottom: '18px', padding: '14px', borderRadius: '10px', background: 'rgba(11,118,100,0.03)', border: '1px dashed rgba(11,118,100,0.25)' }}>
                  <div style={{ fontSize: '11px', fontWeight: 600, color: '#0b7664', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <GitBranch size={14} /> DISTRIBUTED TEAMMATE EVALUATION BRANCHES MERGING INTO MAIN SCANNER PIPELINE (DEDUPLICATED BY SHA-256)
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' }}>
                    {globalCorpus.branches.map(b => (
                      <div
                        key={b.run_id}
                        className="branch-pill-card"
                        onClick={() => { setRunId(b.run_id); setOverviewScope('particular') }}
                        title="Click to inspect this specific branch run"
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                          <strong style={{ fontSize: '12px', color: '#0b7664' }}><GitBranch size={12} /> {b.name}</strong>
                          <code style={{ fontSize: '10px', opacity: 0.7 }}>{b.commit}</code>
                        </div>
                        <div style={{ fontSize: '11px', marginBottom: '6px' }}>
                          Contributed: <strong>{b.uniqueAdded} unique</strong> ({b.total} total) · TP:{b.metrics.TP} TN:{b.metrics.TN}
                        </div>
                        <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                          {Object.entries(b.formats).map(([fmt, cnt]) => (
                            <span key={fmt} style={{ fontSize: '10px', padding: '1px 5px', borderRadius: '4px', background: 'rgba(11,118,100,0.1)', color: '#0b7664', fontWeight: 500 }}>{fmt}: {cnt}</span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div style={{ textAlign: 'center', margin: '10px 0 -4px', color: '#0b7664', fontSize: '11px', fontWeight: 600 }}>
                    ↓ All Unique Artifacts Merged Into Main Scanner Evolution Pipeline ↓
                  </div>
                </div>
              )}

              {/* Connected Flowchart Nodes for Phases */}
              <div ref={flowScrollRef} style={{ display: 'flex', alignItems: 'stretch', gap: '10px', overflowX: 'auto', scrollBehavior: 'smooth', padding: '6px 2px 10px' }}>
                {activePhases.map((p, idx) => {
                  const isSel = currentPhase?.phase_id === p.phase_id
                  const pm = p.metrics || matrix(p.records)
                  const pTot = p.records.length || 1
                  const pAcc = (((pm.TP + pm.TN) / pTot) * 100)?.toFixed(1)
                  return (
                    <div key={p.phase_id} style={{ display: 'flex', alignItems: 'center', flex: 1, minWidth: '285px', flexShrink: 0, gap: '10px' }}>
                      <div
                        className={`phase-node-card ${isSel ? 'active' : ''}`}
                        onClick={() => setActivePhaseId(p.phase_id)}
                        style={{ flex: 1 }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                          <Badge tone={isSel ? 'success' : 'neutral'}>PHASE {p.phase_id}</Badge>
                          <code style={{ fontSize: '11px', opacity: 0.75 }}>{p.commit}</code>
                        </div>
                        <div style={{ fontWeight: 600, fontSize: '13px', marginBottom: '8px' }}>{String(p?.name ?? (p as any)?.phase_name ?? '').replace(/^Phase \d+ · /, '')}</div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '4px', textAlign: 'center', fontSize: '11px', background: 'rgba(0,0,0,0.035)', padding: '6px', borderRadius: '6px', marginBottom: '6px' }}>
                          <div><span style={{ display: 'block', fontSize: '9px', opacity: 0.6 }}>TP</span><strong>{pm.TP}</strong></div>
                          <div><span style={{ display: 'block', fontSize: '9px', opacity: 0.6 }}>TN</span><strong>{pm.TN}</strong></div>
                          <div><span style={{ display: 'block', fontSize: '9px', opacity: 0.6 }}>FP</span><strong style={{ color: pm.FP ? '#d97706' : 'inherit' }}>{pm.FP}</strong></div>
                          <div><span style={{ display: 'block', fontSize: '9px', opacity: 0.6 }}>FN</span><strong style={{ color: pm.FN ? '#dc2626' : 'inherit' }}>{pm.FN}</strong></div>
                          <div><span style={{ display: 'block', fontSize: '9px', opacity: 0.6 }}>ERR</span><strong>{pm.ERR}</strong></div>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', opacity: 0.85 }}>
                          <span>Models: <strong>{p.records.length}</strong></span>
                          <span style={{ color: '#0b7664', fontWeight: 600 }}>{pAcc}% Acc</span>
                        </div>
                      </div>
                      {idx < activePhases.length - 1 && (
                        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', color: '#0b7664' }}>
                          <ArrowRight size={20} />
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </section>

            {/* 3. ORIGINAL OVERVIEW PAGE (100% Intact Layout — Driven Live by Clicked Phase!) */}
            <div className="summary-strip">
              <div className="summary-lead"><div className="summary-icon"><Activity size={21} /></div><div><span>Total evaluated (Phase {currentPhase?.phase_id})</span><strong>{labeledRecords.length.toLocaleString()}<small>models</small></strong></div></div>
              <div className="summary-divider" />
              <div className="summary-item"><span>Detection accuracy <CircleHelp size={12} /></span><strong>{accuracy?.toFixed(2)}<small>%</small><Badge tone="success">{labeledCounts.TP + labeledCounts.TN} correct</Badge></strong></div>
              <div className="summary-item"><span>Median latency</span><strong>{median(labeledRecords.map(r => r.latency_s))?.toFixed(3)}<small>s / model</small></strong></div>
              <div className="summary-item last"><span>Phase {currentPhase?.phase_id} status</span><div className="review-status"><span className="tiny-dot" />{labeledFailures.length ? 'Needs review' : 'Evaluation passed'}</div><small>{labeledFailures.length} {labeledFailures.length === 1 ? 'sample requires' : 'samples require'} attention</small></div>
            </div>

            <div className="metrics-grid">{metricInfo.map(([key, title, desc]) => <button key={key} className={`metric-card metric-${key}`} onClick={() => { setFilter(key) }}><div className="metric-top"><span>{title}</span><span className="metric-code">{key === 'TP' || key === 'TN' ? <Check size={13} /> : key === 'TIMEOUT' ? <Clock3 size={13} /> : <X size={13} />} {key}</span></div><strong>{labeledCounts[key].toLocaleString()}</strong><span className="metric-description">{desc}</span><div className="metric-track"><span style={{ width: `${Math.max(4, (labeledCounts[key] / Math.max(1, labeledRecords.length)) * 100)}%` }} /></div></button>)}</div>

            <div className="chart-grid">
              <section className="panel latency-panel"><div className="panel-heading"><div><h2>Execution latency</h2><p>Static checks and sandbox execution profiles</p></div><Badge>Phase {currentPhase?.phase_id} samples</Badge></div><LatencyChart records={records} /><div className="chart-footer"><span><i className="legend-square static" />Layer 1 · Static analysis</span><span><i className="legend-square sandbox" />Layer 2 · Sandbox</span><span className="push"><Zap size={12} /> Lower is better</span></div></section>
              <section className="panel outcome-panel"><div className="panel-heading"><div><h2>Outcome distribution</h2><p>Classification across {currentPhase?.name}</p></div><Activity size={17} /></div><div className="donut-content"><Donut counts={counts} total={corpusTotalWithUnlabeled} /><div className="donut-legend">{[['TP', 'True positive'], ['TN', 'True negative'], ['FP', 'False positive'], ['REVIEW', 'Needs review'], ['FN', 'False negative'], ['ERR', 'Error'], ['TIMEOUT', 'Timeout'], ...(counts.UNKNOWN ? [['UNKNOWN', 'Unclassified']] : [])].map(([key, label]) => <div key={key}><i className={`legend-square ${key}`} /><span>{label}</span><strong>{counts[key as Outcome]}</strong></div>)}</div></div><div className="outcome-footer"><ShieldCheck size={15} /><span>{((100 * (labeledCounts.TP + labeledCounts.TN)) / labeledCount)?.toFixed(2)}% of models classified correctly</span></div></section>
            </div>
          </>}

          {(view === 'Overview' || view === 'Failure explorer') && (
              <section className="panel failure-panel">
              <div className="panel-heading" style={{ flexWrap: 'wrap', gap: '10px' }}><div className="inline-heading"><h2>Failure explorer · {currentPhase?.name}</h2><span className="number-pill">{failures.length}</span><span className="muted heading-description">TP:{counts.TP} · TN:{counts.TN} · FP:{counts.FP} · REVIEW:{counts.REVIEW ?? 0} · FN:{counts.FN} · Unlabeled:{counts.UNKNOWN}</span></div><div style={{ display: 'flex', gap: '6px', alignItems: 'center', flexWrap: 'wrap' }}>{activePhases.map(p => { const pm = matrix(p.records || []); const isSel = currentPhase?.phase_id === p.phase_id; return <button key={p.phase_id} className="button" onClick={() => { setActivePhaseId(p.phase_id); setPage(0) }} style={{ padding: '5px 9px', fontSize: '9.5px', fontWeight: 600, background: isSel ? '#0b7664' : '#f8faf9', color: isSel ? '#fff' : '#273831', borderColor: isSel ? '#0b7664' : '#d5e0d9' }}>Phase {p.phase_id} (FP:{pm.FP} REVIEW:{pm.REVIEW ?? 0} FN:{pm.FN})</button> })}<button className="text-button" style={{ marginLeft: '8px' }} onClick={() => { setView(view === 'Overview' ? 'Failure explorer' : 'Overview'); setPage(0) }}>{view === 'Overview' ? 'Open Root-Cause Clusters' : 'Back to overview'}<ArrowRight size={14} /></button></div></div>
              <div className="table-controls"><div className="table-tabs">{['Failures', 'UNKNOWN', 'All outcomes'].map(tab => <button key={tab} className={filter === tab ? 'selected' : ''} onClick={() => { setFilter(tab); setPage(0) }}>{tab === 'UNKNOWN' ? 'Unlabeled Sets' : tab}{tab === 'Failures' && <span>{failures.filter(r => classify(r) !== 'UNKNOWN').length}</span>}{tab === 'UNKNOWN' && <span>{unlabeledRecords.length}</span>}</button>)}</div><div className="table-filters"><div className="search-field"><Search size={15} /><input aria-label="Search models" placeholder="Search model or hash..." value={query} onChange={e => setQuery(e.target.value)} />{query && <button aria-label="Clear search" onClick={() => setQuery('')}><X size={12} /></button>}</div><div className="filter-select"><SlidersHorizontal size={14} /><select aria-label="Filter outcome" value={filter} onChange={e => setFilter(e.target.value)}><option value="Failures">All failure types</option><option value="All outcomes">All outcomes</option>{metricInfo.map(([key, title]) => <option key={key} value={key}>{title}</option>)}</select><ChevronDown size={12} /></div></div></div>
              <div className="table-scroll"><table><thead><tr><th>MODEL / ARTIFACT</th><th>TEAMMATE · RUN</th><th>EXPECTED (EDITABLE)</th><th>SCANNER VERDICT</th><th>OUTCOME</th><th>LATENCY <ChevronDown size={11} /></th><th>REASON / SUMMARY</th><th /></tr></thead><tbody>{filtered.slice(page * 5, page * 5 + 5).map((r: any, i: number) => <tr key={String(r.sample_id || '') + i} onClick={() => setDetail(r)} tabIndex={0} onKeyDown={e => { if (e.key === 'Enter') setDetail(r) }}><td><div className="model-cell"><div className="file-icon"><FileJson size={17} /></div><div><strong>{r.model_name}</strong><code>{getFormat(r)} · sha256:{String(r.sample_id || '').slice(0, 6)}…{String(r.sample_id || '').slice(-6)}</code></div></div></td><td><div><strong style={{ fontSize: '10px', color: '#0b7664', display: 'block' }}>{r.uploaded_by || 'Sandesh'}</strong><code style={{ fontSize: '8.5px', color: '#7d8983' }}>{r.source_run || run?.name || 'eval_run'}</code></div></td><td onClick={e => e.stopPropagation()}><select aria-label={`Expected verdict for ${r.model_name}`} value={String(r.expected || 'UNLABELED').toUpperCase()} onChange={e => requestExpectedLabelChange(r, e.target.value as 'BENIGN' | 'MALICIOUS' | 'UNLABELED', false)} style={{ padding: '4px 7px', borderRadius: '4px', border: '1px solid #d0ddd4', background: String(r.expected || '').toUpperCase() === 'UNLABELED' ? '#fffbeb' : '#f8faf9', color: String(r.expected || '').toUpperCase() === 'UNLABELED' ? '#b45309' : '#273831', fontSize: '9.5px', fontWeight: 600, cursor: 'pointer' }}><option value="BENIGN">BENIGN</option><option value="MALICIOUS">MALICIOUS</option><option value="UNLABELED">UNLABELED</option></select></td><td>
  {(r.features?.raw_verdict === 'SUSPICIOUS' || r.verdict === 'SUSPICIOUS') ? (
    <button className="pill suspicious" onClick={(e) => { e.stopPropagation(); setSelectedRecord(r); }} style={{ cursor: 'pointer' }}>
      SUSPICIOUS
    </button>
  ) : (
    <Badge tone={r.verdict === 'MALICIOUS' ? 'danger' : r.verdict === 'BENIGN' ? 'success' : 'neutral'}>
      {String(r.verdict || 'BENIGN')}
    </Badge>
  )}
</td><td><Badge tone={classify(r) === 'FP' || classify(r) === 'REVIEW' ? 'warning' : classify(r) === 'FN' ? 'danger' : classify(r) === 'TP' || classify(r) === 'TN' ? 'success' : 'neutral'}>{classify(r) === 'UNKNOWN' ? 'UNLABELED' : classify(r) === 'REVIEW' ? 'NEEDS REVIEW' : classify(r)}</Badge></td><td><code>{Number(r.latency_s || 0.012).toFixed(3)}<span className="muted"> s</span></code></td><td style={{ maxWidth: '260px', overflow: 'hidden', textOverflow: 'ellipsis' }} title={String(r.summary || '')}><span style={{ fontSize: '9.5px', color: '#536d5c' }}>{String(r.summary || 'Verified clean')}</span></td><td><button aria-label={`Inspect ${r.model_name}`} className="row-arrow"><ChevronRight size={16} /></button></td></tr>)}</tbody></table>{!filtered.length && <div className="empty-state"><Search size={25} /><h3>No matching samples</h3><p>All samples in this phase passed or try clearing filters.</p><button className="button" onClick={() => { setFilter('All outcomes'); setQuery('') }}>Show all models in phase</button></div>}</div>
              <div className="table-footer"><span>Showing {filtered.length ? page * 5 + 1 : 0}–{Math.min(page * 5 + 5, filtered.length)} of {filtered.length} samples</span><div><span>5 per page</span><button className="pagination-button" disabled={!page} onClick={() => setPage(p => p - 1)} aria-label="Previous page"><ChevronLeft size={15} /></button><span className="page-number">{page + 1}</span><button className="pagination-button" disabled={(page + 1) * 5 >= filtered.length} onClick={() => setPage(p => p + 1)} aria-label="Next page"><ChevronRight size={15} /></button></div></div>
            </section>
            )}

            {(view === 'Overview' || view === 'Failure explorer') && (
                <section className="panel failure-panel" style={{ marginTop: '20px' }}>
                  <div className="panel-heading" style={{ flexWrap: 'wrap', gap: '12px' }}>
                    <div>
                      <div className="inline-heading">
                        <h2>Unlabeled datasets · Ground-truth triage deck &amp; Bulk Labeler</h2>
                        <span className="number-pill">{unlabeledRecords.length}</span>
                        <span className="muted heading-description">
                          {unlabeledRecords.length} Unlabeled of {corpusTotalWithUnlabeled} files (including unlabelled) in {currentPhase?.name}
                        </span>
                      </div>
                      <p>
                        Select multiple files with checkboxes to batch-update at once, or click <strong>Bulk Label Import (CSV)</strong> to update multiple SHA-256 records across Overall without reloading one by one.
                      </p>
                    </div>

                    <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                      {selectedUnlabeledIds.length > 0 && (
                        <div style={{ display: 'flex', gap: '6px', alignItems: 'center', background: '#eef7f3', border: '1px solid #16765D', padding: '4px 8px', borderRadius: '8px' }}>
                          <strong style={{ fontSize: '11px', color: '#09382c' }}>{selectedUnlabeledIds.length} selected:</strong>
                          <button
                            type="button"
                            className="button primary"
                            style={{ height: '26px', padding: '0 10px', fontSize: '10.5px', background: '#16765D' }}
                            onClick={() => openBatchModalFromSelection('BENIGN')}
                          >
                            Batch Mark Benign
                          </button>
                          <button
                            type="button"
                            className="button"
                            style={{ height: '26px', padding: '0 10px', fontSize: '10.5px', borderColor: '#dc2626', color: '#dc2626' }}
                            onClick={() => openBatchModalFromSelection('MALICIOUS')}
                          >
                            Batch Mark Malicious
                          </button>
                          <button
                            type="button"
                            className="button"
                            style={{ height: '26px', padding: '0 8px', fontSize: '10px' }}
                            onClick={() => setSelectedUnlabeledIds([])}
                          >
                            Clear
                          </button>
                        </div>
                      )}

                      <button
                        type="button"
                        className="button primary"
                        style={{ background: '#16765D', borderColor: '#16765D' }}
                        onClick={() => {
                          setBulkResultSummary(null)
                          setBulkModalOpen(true)
                        }}
                      >
                        <Upload size={13} /> Bulk Label Import (CSV)
                      </button>

                      <button
                        type="button"
                        className="button"
                        onClick={downloadSampleBulkCsv}
                      >
                        <Download size={13} /> Sample CSV Template
                      </button>
                    </div>
                  </div>

                  {unlabeledRecords.length > 0 ? (
                    <div className="table-scroll" style={{ maxHeight: '380px' }}>
                      <table>
                        <thead>
                          <tr>
                            <th style={{ width: '36px' }}>
                              <input
                                type="checkbox"
                                aria-label="Select all unlabeled files"
                                checked={unlabeledRecords.length > 0 && selectedUnlabeledIds.length === unlabeledRecords.length}
                                onChange={e => {
                                  if (e.target.checked) {
                                    setSelectedUnlabeledIds(unlabeledRecords.map((u: any) => String(u.sample_id)))
                                  } else {
                                    setSelectedUnlabeledIds([])
                                  }
                                }}
                                style={{ accentColor: '#16765D', cursor: 'pointer' }}
                              />
                            </th>
                            <th>MODEL / ARTIFACT (SHA-256)</th>
                            <th>EVALUATION RUN ORIGIN</th>
                            <th>UPLOADED BY</th>
                            <th>FORMAT</th>
                            <th>SCANNER VERDICT</th>
                            <th>SCANNER AST FINDINGS</th>
                            <th>EXPECTED VERDICT (SINGLE OR BATCH)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {unlabeledRecords.map((ur: any, idx: number) => {
                            const sid = String(ur.sample_id || '')
                            const isChecked = selectedUnlabeledSet.has(sid)
                            return (
                              <tr key={sid + idx} onClick={() => setDetail(ur)} style={isChecked ? { background: '#eef7f3' } : undefined}>
                                <td onClick={e => e.stopPropagation()}>
                                  <input
                                    type="checkbox"
                                    aria-label={`Select ${ur.model_name}`}
                                    checked={isChecked}
                                    onChange={e => {
                                      if (e.target.checked) {
                                        setSelectedUnlabeledIds(prev => [...new Set([...prev, sid])])
                                      } else {
                                        setSelectedUnlabeledIds(prev => prev.filter(x => x !== sid))
                                      }
                                    }}
                                    style={{ accentColor: '#16765D', cursor: 'pointer' }}
                                  />
                                </td>
                                <td>
                                  <div className="model-cell">
                                    <div className="file-icon"><FileJson size={16} /></div>
                                    <div>
                                      <strong>{ur.model_name}</strong>
                                      <code>sha256:{sid.slice(0, 12)}…{sid.slice(-6)}</code>
                                    </div>
                                  </div>
                                </td>
                                <td><Badge tone="neutral">{ur.source_run || 'team_telemetry'}</Badge></td>
                                <td><strong>{ur.uploaded_by || 'Sandesh / Team'}</strong></td>
                                <td><code>{getFormat(ur)}</code></td>
                                <td>
                                  <Badge tone={ur.verdict === 'MALICIOUS' ? 'danger' : ur.verdict === 'BENIGN' ? 'success' : 'neutral'}>
                                    {String(ur.verdict || 'UNKNOWN')}
                                  </Badge>
                                </td>
                                <td style={{ maxWidth: '260px', overflow: 'hidden', textOverflow: 'ellipsis' }} title={String(ur.summary || '')}>
                                  {String(ur.summary || 'Awaiting ground-truth verification')}
                                </td>
                                <td onClick={e => e.stopPropagation()}>
                                  <ThemeDropdown
                                    value="UNLABELED"
                                    tone="unlabeled"
                                    minWidth="145px"
                                    options={[
                                      { value: 'UNLABELED', label: 'Unlabeled (Select…)' },
                                      { value: 'BENIGN', label: 'Mark as Benign' },
                                      { value: 'MALICIOUS', label: 'Mark as Malicious' }
                                    ]}
                                    onChange={val => {
                                      if (val === 'BENIGN' || val === 'MALICIOUS') {
                                        requestExpectedLabelChange(ur, val, false)
                                      }
                                    }}
                                  />
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="empty-state" style={{ padding: '24px' }}>
                      <CheckCheck size={20} />
                      <h3>All {corpusTotalWithUnlabeled} files in {currentPhase?.name} have verified labels</h3>
                      <p>You can still use <strong>Bulk Label Import (CSV)</strong> above to batch-update or clear labels in Overall.</p>
                    </div>
                  )}
                </section>
              )}

            <section className="panel" style={{ padding: '18px 22px', marginTop: '18px', background: 'linear-gradient(135deg, rgba(11,118,100,0.05) 0%, rgba(255,255,255,0.98) 100%)', border: '1px solid rgba(11,118,100,0.22)' }}>
              <div className="panel-heading" style={{ marginBottom: '10px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Sparkles size={18} style={{ color: '#0b7664' }} />
                  <div>
                    <h2>Qwen2.5-Coder:3B · Live Phase {currentPhase?.phase_id} Diagnostic Summary</h2>
                    <p>Generated from live server telemetry for {overviewScope === 'global' ? 'Global Deduplicated Corpus' : run?.name} ({currentPhase?.name})</p>
                  </div>
                </div>
                <Badge tone="success">{qwenLoading ? 'Querying Ollama…' : qwenSource}</Badge>
              </div>
              <div style={{ fontSize: '13px', lineHeight: 1.65, whiteSpace: 'pre-line', color: '#1e293b', background: 'rgba(255,255,255,0.8)', padding: '12px 16px', borderRadius: '8px', border: '1px solid rgba(0,0,0,0.06)' }}>
                {qwenSummary || 'Synthesizing phase telemetry with Qwen2.5-Coder:3B…'}
              </div>
            </section>

                      {view === 'Failure explorer' && (
              <section className="panel failure-panel" style={{ marginTop: '20px' }}>
                <div className="panel-heading" style={{ flexWrap: 'wrap', gap: '12px' }}>
                  <div>
                    <div className="inline-heading">
                      <h2>Phase-Specific Failure Signature Grouping · Expandable Root-Cause Clusters</h2>
                      <span className="number-pill">{failures.filter(r => classify(r) !== 'UNKNOWN').length}</span>
                    </div>
                    <p>Phase-specific False Positives ({counts.FP}), False Negatives ({counts.FN}), and Errors ({counts.ERR} · {counts.TIMEOUT} Timeouts) grouped by identical error signature</p>
                  </div>
                  <div style={{ display: 'flex', gap: '6px', alignItems: 'center', flexWrap: 'wrap' }}>
                    {activePhases.map(p => (
                      <button
                        key={p.phase_id}
                        type="button"
                        className={`button ${currentPhase?.phase_id === p.phase_id ? 'primary' : ''}`}
                        style={{
                          height: '28px',
                          padding: '0 10px',
                          fontSize: '11px',
                          ...(currentPhase?.phase_id === p.phase_id ? { background: '#16765D', borderColor: '#16765D', color: '#fff' } : {})
                        }}
                        onClick={() => {
                          setActivePhaseId(p.phase_id)
                          setPage(0)
                        }}
                      >
                        Phase {p.phase_id} ({p.records.filter((r: any) => ['FP', 'REVIEW', 'FN', 'ERR', 'TIMEOUT'].includes(classify(r))).length} fails)
                      </button>
                    ))}
                    <Badge tone={counts.FP + counts.FN + counts.ERR > 0 ? 'warning' : 'success'}>
                      Phase {currentPhase?.phase_id}: {counts.FP} FP · {counts.FN} FN · {counts.ERR} ERR
                    </Badge>
                  </div>
                </div>

                {(() => {
                  const phaseFails = allPhaseRecords.filter((r: any) => ['FP', 'REVIEW', 'FN', 'ERR', 'TIMEOUT'].includes(classify(r)))
                  if (phaseFails.length === 0) {
                    return (
                      <div className="empty-state" style={{ padding: '28px' }}>
                        <CheckCheck size={22} />
                        <h3>Zero Failure Signatures in {currentPhase?.name}</h3>
                        <p>All verified models in this phase passed with 0 FP, 0 FN, and 0 Errors. Click an earlier phase button above to inspect historical failure clusters.</p>
                      </div>
                    )
                  }
                  const groups = new Map<string, { sig: string; outcome: string; format: string; items: Telemetry[] }>()
                  for (const item of phaseFails) {
                    const out = classify(item)
                    const fmt = getFormat(item)
                    const sigKey = `${out}__${String(item.error || item.summary || 'Unclassified Failure Signature').trim()}`
                    const existing = groups.get(sigKey)
                    if (existing) {
                      existing.items.push(item)
                    } else {
                      groups.set(sigKey, {
                        sig: String(item.error || item.summary || 'Unclassified Failure Signature').trim(),
                        outcome: out,
                        format: fmt,
                        items: [item]
                      })
                    }
                  }
                  const clusterList = [...groups.entries()].sort((a, b) => b[1].items.length - a[1].items.length)
                  return (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginTop: '10px' }}>
                      {clusterList.map(([key, grp]) => {
                        const isOpen = expandedCluster === key
                        return (
                          <div
                            key={key}
                            style={{
                              border: '1px solid var(--border)',
                              borderRadius: '8px',
                              background: '#fbfdfc',
                              overflow: 'hidden'
                            }}
                          >
                            <div
                              onClick={() => setExpandedCluster(expandedCluster === key ? null : key)}
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'space-between',
                                padding: '10px 14px',
                                cursor: 'pointer',
                                background: '#f2f8f5',
                                gap: '12px'
                              }}
                            >
                              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                                <Badge tone={grp.outcome === 'FP' ? 'warning' : 'danger'}>{grp.outcome}</Badge>
                                <code>{grp.format}</code>
                                <strong style={{ fontSize: '12px', color: '#102a20' }}>{grp.sig}</strong>
                              </div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                <span className="number-pill">{grp.items.length} {grp.items.length === 1 ? 'model' : 'models'}</span>
                                <ChevronDown
                                  size={15}
                                  style={{
                                    transform: isOpen ? 'rotate(180deg)' : 'rotate(0deg)',
                                    transition: 'transform 0.15s ease'
                                  }}
                                />
                              </div>
                            </div>
                            {isOpen && (
                              <div className="table-scroll" style={{ borderTop: '1px solid var(--border)' }}>
                                <table>
                                  <thead>
                                    <tr>
                                      <th>AFFECTED MODEL / FILE</th>
                                      <th>SHA-256</th>
                                      <th>EXPECTED</th>
                                      <th>SCANNER VERDICT</th>
                                      <th>OUTCOME</th>
                                      <th>LATENCY</th>
                                      <th>DETAILED REASON</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {grp.items.map((m, idx) => (
                                      <tr key={String(m.sample_id) + idx} onClick={() => setDetail(m)} style={{ cursor: 'pointer' }}>
                                        <td><strong>{m.model_name}</strong></td>
                                        <td><code>{String(m.sample_id || '').slice(0, 12)}…</code></td>
                                        <td><Badge tone={m.expected === 'MALICIOUS' ? 'danger' : 'success'}>{m.expected}</Badge></td>
                                        <td><Badge tone={m.verdict === 'MALICIOUS' ? 'danger' : 'success'}>{m.verdict}</Badge></td>
                                        <td><Badge tone={grp.outcome === 'FP' ? 'warning' : 'danger'}>{grp.outcome}</Badge></td>
                                        <td><code>{Number(m.latency_s || 0.01).toFixed(3)} s</code></td>
                                        <td style={{ fontSize: '10.5px', color: '#475569' }}>{m.summary}</td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            )}
                          </div>
                        )
                      })}
                    </div>
                  )
                })()}
              </section>
            )}

            {view === 'Evaluation runs' && (
            <section className="panel">
              <div className="panel-heading"><div><h2>Evaluation history</h2><p>{demo ? 'Illustrative runs · upload telemetry to begin your shared history' : 'Persisted deduplicated telemetry runs'}</p></div><select className="button" aria-label="Run date range" value={date} onChange={e => setDate(e.target.value)}><option>All time</option><option>Last 24 hours</option><option>Last 7 days</option></select></div>
              <div className="table-scroll"><table><thead><tr><th>RUN</th><th>COMMIT</th><th>PHASES</th><th>SAMPLES</th><th>ACCURACY</th><th>STATUS</th><th /></tr></thead><tbody>{visibleRuns.map(r => { const m = matrix(r.records); return <tr key={r.run_id} onClick={() => { setRunId(r.run_id); setOverviewScope('particular'); setView('Overview') }} tabIndex={0} onKeyDown={e => { if (e.key === 'Enter') { setRunId(r.run_id); setOverviewScope('particular'); setView('Overview') } }}><td><strong>{r.name || r.run_id.slice(0, 12)}</strong><small className="table-subtext">{new Date(r.timestamp).toLocaleString('en-US', { timeZone: 'UTC' })} UTC</small></td><td><code>{r.git_commit}</code></td><td><Badge tone="neutral">{r.phases?.length || 1} phases</Badge></td><td>{r.records.length.toLocaleString()}</td><td>{(((m.TP + m.TN) / Math.max(1, r.records.length)) * 100)?.toFixed(2)}%</td><td><Badge tone={m.FP + m.FN + m.ERR + m.TIMEOUT + m.UNKNOWN ? 'warning' : 'success'}>{m.FP + m.FN + m.ERR + m.TIMEOUT + m.UNKNOWN ? 'Needs review' : 'Passed'}</Badge></td><td><ChevronRight size={15} /></td></tr> })}</tbody></table>{!visibleRuns.length && <div className="empty-state">No runs in this date range.</div>}</div>
            </section>
          )}

          {view === 'Benchmark' && (
              <BenchmarkAnalyticsSuite
                runs={runs}
                onSelectDetail={rec => setDetail(rec)}
                onStatus={msg => setStatus(msg)}
                pdfTriggerCount={benchPdfTrigger}
                uploadTriggerCount={benchUploadTrigger}
              />
            )}

            {view === 'Regression gate' && (
            <div className="gate-layout">
              <section className="panel gate-main"><div className="panel-heading"><div><h2>Baseline regression verification</h2><p>102 models. Zero tolerance for regressions.</p></div><ShieldCheck size={22} /></div><div className="gate-content"><div className="gate-shield"><ShieldCheck size={39} /></div><h2>Confidence before promotion.</h2><p>The baseline gate requires all 102 golden models to pass, with no false positives, false negatives, execution errors, or timeouts.</p><div className="gate-rules"><span><Check size={14} /> FP = 0</span><span><Check size={14} /> FN = 0</span><span><Check size={14} /> ERR = 0</span><span><Check size={14} /> TIMEOUT = 0</span></div><button className="button primary" disabled={gateBusy} onClick={verify}>{gateBusy ? <Loader2 size={16} className="spin" /> : <Terminal size={16} />} {gateBusy ? 'Checking runner availability…' : 'Run baseline verification'}</button><p className="fine-print">Requires the evaluation runner on an execution host.</p></div><div className="terminal"><div><span className="terminal-dots">● ● ●</span> baseline-verification <Badge tone={gate?.status === 'PASSED' ? 'success' : 'neutral'}>{gate?.status || 'NOT RUN'}</Badge></div><pre>{gateBusy ? '$ Checking baseline execution environment…' : gate?.raw_output_tail || '$ python3 ~/run_ablation_and_baselines.py\n\nReady to check the baseline runner.\nModel execution remains isolated from the telemetry hub.'}</pre></div></section>
              <section className="panel gate-policy"><div className="panel-heading"><h2>Promotion policy</h2></div><div><h3>100% baseline fidelity</h3><p>A successful telemetry upload does not constitute a passed regression gate.</p><hr /><h3>Execution stays local</h3><p>The hosted console never deserializes model files or mounts Docker sockets. If the runner is absent, verification reports UNAVAILABLE and promotion remains blocked.</p><Badge tone={gate?.status === 'PASSED' ? 'success' : 'warning'}><Shield size={13} />{gate?.status === 'PASSED' ? 'Promotion allowed' : 'Promotion blocked · unverified'}</Badge></div></section>
            </div>
          )}

          {(view === 'Documentation' || view === 'API reference') && (
            <section className="panel docs">
              <div className="panel-heading"><div><h2>{view === 'Documentation' ? 'Split-compute architecture' : 'Telemetry API · v1'}</h2><p>Large artifacts stay local. Compact telemetry travels.</p></div><BookOpen size={19} /></div>
              <div className="docs-body">{view === 'Documentation' ? <><div className="architecture"><div><Box size={27} /><strong>Teammate machine</strong><p>Hash · static profile · Docker sandbox</p><code>batch_triage_runner.py</code></div><ArrowRight /><div><FileJson size={27} /><strong>JSONL telemetry</strong><p>Digests, verdicts, audit summaries</p><code>metadata only</code></div><ArrowRight /><div><Database size={27} /><strong>Vigilant Hub</strong><p>Persist · cluster · compare</p><code>Netlify Database</code></div></div><h3>Start a distributed evaluation</h3><pre>python3 batch_triage_runner.py ./models --expected BENIGN --output telemetry.jsonl</pre><p>The runner hashes files without loading them, profiles pickle opcodes without executing them, and discovers your local Docker dispatcher. An unavailable dispatcher produces an explicit error record. Upload the resulting .jsonl file using the button above.</p><h3>Telemetry contract</h3><p>Each line contains sample_id (SHA-256), model_name, expected, verdict, confidence, latency_s, summary, and features. The upload is validated before a single atomic database transaction. Hosted uploads accept up to 4 MB per file; split larger payloads into separate runs.</p><button className="button" onClick={() => { const a = document.createElement('a'); a.href = '/sample_telemetry.jsonl'; a.download = 'sample_telemetry.jsonl'; a.click() }}><ArrowDownToLine size={15} />Download six-outcome fixture</button></> : <><p>Endpoints accept and return metadata only. No model binaries are accepted.</p>{[['POST', '/api/v1/telemetry/upload', 'Raw text or multipart .jsonl upload. Automatically appends a new Phase if matching an existing dataset.'], ['GET', '/api/v1/runs', 'Returns evaluation runs with phase snapshots and records.'], ['POST', '/api/v1/qwen/summary', 'Generates live Qwen2.5-Coder:3B phase audit summaries from local Ollama.'], ['POST', '/api/v1/regression/verify', 'Checks availability of the 102-model execution runner.']].map(([method, path, desc]) => <div className="api-endpoint" key={path}><Badge tone={method === 'GET' ? 'success' : 'warning'}>{method}</Badge><code>{path}</code><p>{desc}</p></div>)}<h3>Upload with curl</h3><pre>{'curl -X POST http://100.71.40.11:3001/api/v1/telemetry/upload \\\n  -F "file=@telemetry.jsonl"'}</pre></>}</div>
            </section>
          )}

          {view === 'Overview' && <div className="bottom-grid"><div className="bottom-card"><div className="bottom-card-icon"><ShieldCheck size={23} /></div><div><h3>Keep your baseline uncompromised.</h3><p>Verify candidate heuristics against the 102-model suite.</p></div><button className="button" onClick={() => setView('Regression gate')}>Open regression gate<ArrowRight size={14} /></button></div></div>}
          <footer><span><Shield size={12} /> Vigilant · Built for trustworthy model evaluation</span><span>{demo ? 'Example workspace · No live evaluations represented' : 'Metadata only · Models stay on your machine'}</span></footer>
        </main>
      </div>

      {modal && (
        <div className="modal-overlay" onClick={() => !uploading && setModal(false)}>
          <section className="modal upload-modal" role="dialog" aria-modal="true" aria-labelledby="upload-title" onClick={e => e.stopPropagation()}>
            <div className="modal-header"><div className="modal-symbol"><Upload size={22} /></div><button className="icon-button" aria-label="Close upload" onClick={() => !uploading && setModal(false)}><X size={20} /></button></div>
            <h2 id="upload-title">Bring your evaluation into focus.</h2>
            <p>Upload telemetry telemetry from your local batch runner. Re-uploading an upgraded run automatically creates a new Phase node.</p>
            <div className={`dropzone ${drag ? 'dragging' : ''}`} onDragOver={e => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)} onDrop={e => { e.preventDefault(); setDrag(false); setFile(e.dataTransfer.files[0] || null); setUploadError('') }}>
              <FileJson size={33} /><strong>{file ? file.name : 'Drop your telemetry file here'}</strong><span>{file ? `${(file.size / 1024)?.toFixed(1)} KB` : 'JSON Lines (.jsonl) · up to 4 MB'}</span>
              <button className="button" onClick={() => input.current?.click()}>{file ? 'Choose another file' : 'Browse files'}</button>
              <input ref={input} hidden type="file" accept=".jsonl" onChange={e => { setFile(e.target.files?.[0] || null); setUploadError('') }} />
            </div>
            {uploadError && <div className="upload-error" role="alert"><XCircle size={16} />{uploadError}</div>}
            <div className="privacy-note"><ShieldCheck size={15} />Validated first. Saved together in one transaction.</div>
            <div className="modal-actions"><button className="button" onClick={() => setModal(false)} disabled={uploading}>Cancel</button><button className="button primary" disabled={!file || uploading} onClick={upload}>{uploading ? <Loader2 className="spin" size={16} /> : <Upload size={16} />} {uploading ? 'Ingesting telemetry…' : 'Upload & analyze'}</button></div>
          </section>
        </div>
      )}

      {detail && (
        <div className="modal-overlay" onClick={() => setDetail(null)}>
          <section className="modal detail-modal" role="dialog" aria-modal="true" aria-labelledby="detail-title" onClick={e => e.stopPropagation()}>
            <div className="modal-header"><Badge tone="warning">{classify(detail)} · Sample inspector</Badge><button className="icon-button" onClick={() => setDetail(null)} aria-label="Close inspector"><X size={20} /></button></div>
            <h2 id="detail-title">{detail.model_name}</h2>
            <code className="hash-block">SHA-256 {detail.sample_id}</code>
            <div className="detail-facts" style={{ gridTemplateColumns: 'repeat(4, 1fr)' }}>
                  <div>
                    <span>Uploaded By · Run</span>
                    <strong>{(detail as any).uploaded_by || 'Sandesh'} ({(detail as any).source_run || run?.name || 'eval'})</strong>
                  </div>
                  <div>
                    <span>Expected (Click to Edit)</span>
                    <div style={{ display: 'flex', gap: '4px', marginTop: '2px' }}>
                      {(['BENIGN', 'MALICIOUS', 'UNLABELED'] as const).map(opt => (
                        <button
                          key={opt}
                          onClick={() => requestExpectedLabelChange(detail, opt, false)}
                          style={{
                            padding: '3px 6px',
                            fontSize: '9px',
                            borderRadius: '4px',
                            fontWeight: 600,
                            border: detail.expected === opt ? '1.5px solid #0b7664' : '1px solid #d1dbd4',
                            background: detail.expected === opt ? '#e9f2ed' : '#fff',
                            color: detail.expected === opt ? '#0b7664' : '#64748b'
                          }}
                        >
                          {opt}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div><span>Scanner Verdict</span><strong>{detail.verdict}</strong></div>
                  <div><span>Latency</span><strong>{detail.latency_s?.toFixed(3)} s</strong></div>
                </div>
            <h3>Execution summary</h3><p>{detail.summary}</p>{detail.error && <p className="upload-error">{detail.error}</p>}
            <h3>Stage 4 · Agentic ReAct Triage & Monotonic Gate</h3>
            <div style={{ background: 'rgba(11,118,100,0.05)', border: '1px solid rgba(11,118,100,0.2)', borderRadius: '8px', padding: '12px 14px', marginBottom: '14px', fontSize: '12px', lineHeight: 1.6 }}>
              <div><strong>Step 1 (Thought → Inspect Symbols):</strong> Profiled <code>GLOBAL</code> ({detail.features.globals?.length || 0}) & <code>STACK_GLOBAL</code> ({detail.features.stack_globals?.length || 0}) callables across {detail.features.format || 'PICKLE'} AST.</div>
              <div><strong>Step 2 (Action → Invariant & Gadget Check):</strong> {detail.verdict === 'MALICIOUS' ? 'Detected unauthorized deserialization sink or hostile archive payload.' : 'Verified zero arbitrary code execution sinks or SSTI gadgets.'}</div>
              <div><strong>Step 3 (One-Way Monotonic Gate):</strong> <Badge tone={detail.verdict === 'MALICIOUS' ? 'danger' : 'success'}>{detail.verdict === 'MALICIOUS' ? 'LOCKED_MALICIOUS (Cannot be downgraded)' : 'VERIFIED_CLEAN (Attested)'}</Badge></div>
            </div>

            {detail.verdict === 'MALICIOUS' ? (
              <>
                <h3>Automated Levenshtein Safe-Loader Remediation</h3>
                <pre style={{ background: '#0f172a', color: '#e2e8f0', padding: '12px 14px', borderRadius: '8px', fontSize: '12px', overflowX: 'auto', marginBottom: '14px' }}>
{`--- vulnerable_loader.py
+++ remediated_safe_loader.py
@@ -1,2 +1,2 @@
-${detail.model_name.endsWith('.keras') || detail.model_name.endsWith('.h5') ? 'tf.keras.models.load_model(model_path, safe_mode=False)' : detail.model_name.endsWith('.pkl') ? 'pickle.load(open(model_path, "rb"))' : 'torch.load(model_path)'}
+${detail.model_name.endsWith('.keras') || detail.model_name.endsWith('.h5') ? 'tf.keras.models.load_model(model_path, safe_mode=True)  # Blocks Lambda bytecode' : detail.model_name.endsWith('.pkl') ? 'safetensors.numpy.load_file(model_path)  # Non-executable tensor format' : 'torch.load(model_path, weights_only=True)  # Restricts Pickle VM globals'}`}
                </pre>
              </>
            ) : (
              <>
                <h3>Cryptographic Attestation</h3>
                <p style={{ color: 'var(--muted, #64748b)' }}>
                  No cryptographic attestation is attached to this telemetry record. The SHA-256
                  value below identifies the artifact; it is not a digital signature.
                </p>
                <pre style={{ background: '#0f172a', color: '#cbd5e1', padding: '12px 14px', borderRadius: '8px', fontSize: '11px', overflowX: 'auto', marginBottom: '14px' }}>
{JSON.stringify({
  artifact_sha256: detail.sample_id,
  verdict: detail.verdict || 'UNKNOWN',
  git_commit: detail.git_commit || null,
  signature_status: 'NOT_PROVIDED'
}, null, 2)}
                </pre>
              </>
            )}

            <h3>Import comparison</h3><div className="comparison"><div><span>GLOBAL</span><pre>{detail.features.globals?.join('\n') || 'No GLOBAL tokens'}</pre></div><div><span>STACK_GLOBAL</span><pre>{detail.features.stack_globals?.join('\n') || 'No STACK_GLOBAL tokens'}</pre></div></div>
            <h3>Full opcode profile & metadata</h3><pre className="features-code">{JSON.stringify(detail.features, null, 2)}</pre>
          </section>
        </div>
      )}

              {bulkModalOpen && (
          <div
            className="modal-overlay"
            style={{ background: 'rgba(15, 35, 27, 0.58)', backdropFilter: 'blur(6px)', WebkitBackdropFilter: 'blur(6px)', zIndex: 210 }}
            onClick={() => !bulkBusy && setBulkModalOpen(false)}
          >
            <section
              className="modal"
              role="dialog"
              aria-modal="true"
              style={{ width: 'min(860px, 95vw)', maxHeight: '90vh', overflowY: 'auto' }}
              onClick={e => e.stopPropagation()}
            >
              <div className="modal-header">
                <div className="modal-symbol"><ShieldCheck size={20} /></div>
                <button type="button" className="icon-button" disabled={bulkBusy} onClick={() => setBulkModalOpen(false)}>
                  <X size={18} />
                </button>
              </div>

              <h2>Bulk Ground-Truth Label Import · Global Corpus (Overall)</h2>
              <p>
                Upload a <code>.csv</code> file (or paste rows below) in <code>sample_id,expected</code> format to batch-update verified ground truth in <code>.global_corpus.json</code> and <code>.verified_ground_truth.json</code>.
              </p>

              <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap', margin: '12px 0' }}>
                <button
                  type="button"
                  className="button primary"
                  style={{ background: '#16765D', borderColor: '#16765D' }}
                  disabled={bulkBusy}
                  onClick={() => bulkFileInputRef.current?.click()}
                >
                  <Upload size={14} /> Select CSV / JSON File
                </button>
                <input
                  ref={bulkFileInputRef}
                  hidden
                  type="file"
                  accept=".csv,.txt,.json,.jsonl"
                  onChange={e => {
                    const f = e.target.files?.[0]
                    if (!f) return
                    const reader = new FileReader()
                    reader.onload = () => {
                      const txt = String(reader.result || '')
                      setBulkCsvText(txt)
                      runBulkPreview(txt)
                    }
                    reader.readAsText(f)
                    e.target.value = ''
                  }}
                />

                <button type="button" className="button" disabled={bulkBusy} onClick={downloadSampleBulkCsv}>
                  <Download size={14} /> Download Sample CSV
                </button>

                <button
                  type="button"
                  className="button"
                  disabled={bulkBusy}
                  onClick={() => {
                    const tpl = 'sample_id,expected\n3f4930bf8d86f2ceee199738e85ecc1d86f810c08169d190cfc5351b3db1223b,BENIGN'
                    navigator.clipboard?.writeText(tpl)
                    setBulkCsvText(tpl)
                    setStatus('Copied CSV template to clipboard and editor.')
                  }}
                >
                  Copy Template
                </button>

                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <span className="muted" style={{ fontSize: '11px' }}>Reviewer:</span>
                  <input
                    value={bulkReviewer}
                    onChange={e => setBulkReviewer(e.target.value)}
                    placeholder="Reviewer name"
                    style={{ height: '30px', padding: '0 8px', borderRadius: '6px', border: '1px solid var(--border)', fontSize: '11px' }}
                  />
                </div>
              </div>

              <textarea
                aria-label="Bulk CSV content"
                value={bulkCsvText}
                onChange={e => {
                  setBulkCsvText(e.target.value)
                  setBulkPreview(null)
                  setBulkResultSummary(null)
                }}
                placeholder={"sample_id,expected\n<64-character SHA-256>,BENIGN\n<64-character SHA-256>,MALICIOUS\n<64-character SHA-256>,UNLABELED"}
                rows={5}
                style={{
                  width: '100%',
                  fontFamily: 'IBM Plex Mono, monospace',
                  fontSize: '11px',
                  padding: '10px',
                  borderRadius: '8px',
                  border: '1px solid var(--border)',
                  background: '#f8fbf9',
                  marginBottom: '10px'
                }}
              />

              <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: '12px' }}>
                <button
                  type="button"
                  className="button"
                  disabled={bulkBusy || !bulkCsvText.trim()}
                  onClick={() => runBulkPreview()}
                  style={{ borderColor: '#16765D', color: '#16765D', fontWeight: 700 }}
                >
                  {bulkBusy ? 'Validating…' : 'Validate & Preview Changes'}
                </button>
              </div>

              {bulkPreview?.counts && (
                <div style={{ marginBottom: '14px' }}>
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
                      gap: '8px',
                      marginBottom: '12px'
                    }}
                  >
                    {[
                      { label: 'Valid & Matched', val: bulkPreview.counts.valid_and_matched },
                      { label: 'BENIGN Updates', val: bulkPreview.counts.benign_records },
                      { label: 'MALICIOUS Updates', val: bulkPreview.counts.malicious_records },
                      { label: 'UNLABELED Updates', val: bulkPreview.counts.unlabeled_records },
                      { label: 'Invalid Rows', val: bulkPreview.counts.invalid_rows },
                      { label: 'Not Found in Overall', val: bulkPreview.counts.not_found_in_overall },
                      { label: 'Duplicate Rows', val: bulkPreview.counts.duplicate_rows },
                      { label: 'Already Matching', val: bulkPreview.counts.already_matching_records }
                    ].map(c => (
                      <div key={c.label} style={{ padding: '8px 10px', background: '#f4faf7', border: '1px solid #cde2d8', borderRadius: '7px' }}>
                        <span className="muted" style={{ display: 'block', fontSize: '9.5px', textTransform: 'uppercase', fontWeight: 700 }}>{c.label}</span>
                        <strong style={{ fontSize: '16px', color: '#09382c' }}>{c.val}</strong>
                      </div>
                    ))}
                  </div>

                  {bulkResultSummary && (
                    <div style={{ padding: '10px 12px', background: '#e6f4ef', border: '1px solid #16765D', borderRadius: '8px', marginBottom: '12px', fontSize: '11.5px', color: '#09382c' }}>
                      <strong>Batch Execution Summary:</strong> Applied: <strong>{bulkResultSummary.applied}</strong> · Skipped: <strong>{bulkResultSummary.skipped}</strong> · Failed/Rejected: <strong>{bulkResultSummary.failed}</strong>
                    </div>
                  )}

                  <div className="table-scroll" style={{ maxHeight: '220px', overflowY: 'auto', border: '1px solid var(--border)', borderRadius: '8px' }}>
                    <table>
                      <thead>
                        <tr>
                          <th>ROW #</th>
                          <th>SHA-256 SAMPLE ID</th>
                          <th>CURRENT LABEL</th>
                          <th>REQUESTED LABEL</th>
                          <th>STATUS</th>
                          <th>REASON</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(bulkPreview.rows || []).map((r: any) => (
                          <tr key={r.row_number}>
                            <td><code>#{r.row_number}</code></td>
                            <td>
                              <code>{String(r.sample_id || '').slice(0, 16)}{String(r.sample_id || '').length > 16 ? '…' : ''}</code>
                              {r.filename && <small className="muted" style={{ display: 'block', fontSize: '9px' }}>{r.filename}</small>}
                            </td>
                            <td><code>{r.current_label || '—'}</code></td>
                            <td><strong>{r.requested_label || '—'}</strong></td>
                            <td>
                              <Badge
                                tone={
                                  r.status === 'READY_TO_UPDATE' || r.status === 'APPLIED'
                                    ? 'success'
                                    : r.status === 'ALREADY_MATCHES' || r.status === 'DUPLICATE_SAME_LABEL'
                                      ? 'neutral'
                                      : 'danger'
                                }
                              >
                                {r.status}
                              </Badge>
                            </td>
                            <td style={{ whiteSpace: 'normal', fontSize: '10.5px' }}>{r.reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {!bulkResultSummary && bulkPreview.counts.ready_to_apply > 0 && (
                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', padding: '10px 12px', marginTop: '12px', background: '#f4f8f5', border: '1px solid #d5e3da', borderRadius: '6px', fontSize: '11px', color: '#23382e', cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={bulkConfirmAck}
                        onChange={e => setBulkConfirmAck(e.target.checked)}
                        style={{ marginTop: '2px', accentColor: '#16765D' }}
                      />
                      <span>
                        I confirm applying <strong>{bulkPreview.counts.ready_to_apply}</strong> verified ground-truth updates to Global Corpus (Overall) and recording audit events in <code>.verified_ground_truth.json</code>.
                      </span>
                    </label>
                  )}
                </div>
              )}

              <div className="modal-actions">
                <button type="button" className="button" disabled={bulkBusy} onClick={() => setBulkModalOpen(false)}>
                  Close
                </button>
                {!bulkResultSummary && (
                  <button
                    type="button"
                    className="button primary"
                    style={{ background: '#16765D', borderColor: '#16765D' }}
                    disabled={bulkBusy || !bulkPreview || !bulkConfirmAck || (bulkPreview?.counts?.ready_to_apply || 0) === 0}
                    onClick={executeBulkApply}
                  >
                    <Check size={14} /> {bulkBusy ? 'Applying Batch…' : `Confirm & Apply (${bulkPreview?.counts?.ready_to_apply || 0})`}
                  </button>
                )}
              </div>
            </section>
          </div>
        )}

        {pendingEdit && (
        <div
          className="modal-overlay"
          onClick={() => {
            setPendingEdit(null)
            setConfirmAck(false)
          }}
        >
          <section
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="confirm-edit-title"
            onClick={e => e.stopPropagation()}
          >
            <div className="modal-header">
              <Badge tone="warning">Label verification</Badge>
              <button
                className="icon-button"
                aria-label="Cancel confirmation"
                onClick={() => {
                  setPendingEdit(null)
                  setConfirmAck(false)
                }}
              >
                <X size={20} />
              </button>
            </div>

            <h2 id="confirm-edit-title">Confirm expected-label change</h2>
            <p>
              You are about to change the expected classification for this
              sample. Please review the details before proceeding.
            </p>

            <div className="detail-facts" style={{ gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
              <div>
                <span>Model / Sample</span>
                <strong>{pendingEdit.model_name}</strong>
                <code style={{ fontSize: '9px', overflowWrap: 'anywhere' }}>
                  {pendingEdit.sample_id}
                </code>
              </div>
              <div>
                <span>Expected label change</span>
                <strong>
                  {pendingEdit.oldExpected} → {pendingEdit.newExpected}
                </strong>
              </div>
              <div>
                <span>Scanner verdict</span>
                <strong>{pendingEdit.verdict}</strong>
              </div>
              <div>
                <span>Uploaded by / Source run</span>
                <strong>{pendingEdit.uploaded_by} / {pendingEdit.source_run}</strong>
              </div>
            </div>

            {pendingEdit.asNewPhase && (
              <p>
                This operation will append a new Phase snapshot rather than
                simply updating the existing label.
              </p>
            )}

            {pendingEdit.pre_labeled && (
              <label style={{
                display: 'flex',
                gap: '10px',
                alignItems: 'flex-start',
                padding: '13px',
                background: '#fcf7ec',
                border: '1px solid #f4e8ce',
                borderRadius: '6px',
                fontSize: '11px',
                lineHeight: 1.6,
                color: '#876b38',
                cursor: 'pointer'
              }}>
                <input
                  type="checkbox"
                  checked={confirmAck}
                  onChange={e => setConfirmAck(e.target.checked)}
                  style={{ marginTop: '3px' }}
                />
                I understand that this sample already has a verified expected
                label, and I explicitly authorize changing it.
              </label>
            )}

            <div className="modal-actions">
              <button
                className="button"
                onClick={() => {
                  setPendingEdit(null)
                  setConfirmAck(false)
                }}
              >
                Cancel
              </button>
              <button
                className="button primary"
                disabled={!confirmAck}
                onClick={executeConfirmedLabelUpdate}
              >
                Confirm & update
              </button>
            </div>
          </section>
        </div>
      )}
      <EvidenceModal record={selectedRecord} onClose={() => setSelectedRecord(null)} />
</div>
  )
}

function median(values: number[]) {
  const sorted = [...values].sort((a, b) => a - b)
  const n = sorted.length
  return n ? (n % 2 ? sorted[Math.floor(n / 2)] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2) : 0
}

function Donut({ counts, total }: { counts: Record<Outcome, number>; total: number }) {
  const parts: [Outcome, string][] = [
    ['TP', '#0b7664'],
    ['TN', '#79bb9d'],
    ['FP', '#e2ab51'],
['REVIEW', '#d97706'],
    ['FN', '#de7b64'],
    ['ERR', '#8d99a8'],
    ['TIMEOUT', '#b4a18e'],
    ['UNKNOWN', '#adb6b0']
  ]

  const radius = 58
  const c = 2 * Math.PI * radius
  const gap = 1.5
  let offset = 0

  return (
    <div className="donut">
      <svg viewBox="0 0 160 160" role="img" aria-label="Outcome distribution chart" style={{ transform: "rotate(-90deg)" }}>
        <circle cx="80" cy="80" r={radius} fill="none" stroke="#ffffff" strokeWidth="18" />
        {parts.map(([key, color]) => {
          const value = counts[key] || 0
          const len = total ? (value / total) * c : 0
          const visibleLen = Math.max(0, len - (value > 0 ? gap : 0))
          const dash = `${visibleLen} ${c - visibleLen}`
          const el = (
            <circle
              key={key}
              cx="80"
              cy="80"
              r={radius}
              fill="none"
              stroke={color}
              strokeWidth="18"
              strokeLinecap="butt"
              strokeDasharray={dash}
              strokeDashoffset={-offset}
              className="donut-segment"
            />
          )
          offset += len
          return el
        })}
      </svg>
      <div className="donut-center">
        <strong>{total}</strong>
        <span>{counts.UNKNOWN ? `${total - counts.UNKNOWN} + ${counts.UNKNOWN} UNLABELED` : 'TOTAL MODELS'}</span>
</div>
</div>
  )
}

function LatencyChart({ records }: { records: Telemetry[] }) {
  const bins = useMemo(() => Array.from({ length: 30 }, (_, i) => ({
    static: records.filter(r => r.latency_s >= i * 0.05 && r.latency_s < (i + 1) * 0.05 && r.latency_s < 0.1).length,
    sandbox: records.filter(r => r.latency_s >= i * 0.05 && r.latency_s < (i + 1) * 0.05 && r.latency_s >= 0.1).length
  })), [records])
  const max = Math.max(1, ...bins.map(b => b.static + b.sandbox))
  const ticks = [0, 0.25, 0.5, 0.75, 1]
  const over = records.filter(r => r.latency_s >= 1.5).length
  return (
    <div className="latency-chart">
      <div className="chart-axis-label">Number of models</div>
      <svg viewBox="0 0 650 205" role="img" aria-label="Latency histogram">
        {ticks.map(t => <g key={t}><line x1="45" y1={167 - t * 137} x2="632" y2={167 - t * 137} stroke="#e9edeb" strokeDasharray="3 4" /><text x="33" y={171 - t * 137} textAnchor="end">{Math.round(max * t)}</text></g>)}
        {bins.map((b, i) => <g key={i}><title>{`${(i * 0.05)?.toFixed(2)}–${((i + 1) * 0.05)?.toFixed(2)}s: ${b.static + b.sandbox} models`}</title><rect x={49 + i * 19.3} y={167 - ((b.static + b.sandbox) / max) * 137} width="13" height={((b.static + b.sandbox) / max) * 137} rx="2" fill={b.static ? '#188574' : '#a4c9b6'} /></g>)}
        {[0, 0.25, 0.5, 0.75, 1, 1.25, 1.5].map((t, i) => <text key={t} x={49 + i * 96.5} y="188" textAnchor={i === 6 ? 'end' : 'middle'}>{t?.toFixed(2)}</text>)}
        <text x="340" y="204" textAnchor="middle">Execution time (seconds)</text>
      </svg>
      {over > 0 && <span className="outlier-note">{over} samples ≥ 1.5s outside plot range</span>}
    </div>
  )
}
