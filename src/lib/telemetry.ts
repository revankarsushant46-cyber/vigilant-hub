export type Verdict = 'MALICIOUS' | 'BENIGN' | 'SUSPICIOUS' | 'ERROR' | 'TIMEOUT' | 'UNKNOWN'
export type ExpectedLabel = 'MALICIOUS' | 'BENIGN' | 'UNLABELED'
export type Outcome = 'TP' | 'TN' | 'FP' | 'FN' | 'REVIEW' | 'ERR' | 'TIMEOUT' | 'UNKNOWN'

export interface Telemetry {
   sample_id: string
  model_name: string
  format?: string
  split?: string
  provenance?: string
  git_commit?: string
  expected: ExpectedLabel
  verdict: Verdict
  confidence: 'HIGH' | 'MEDIUM' | 'LOW' | string
  summary: string
  latency_s: number
  error?: string | null
  source_run?: string
  uploaded_by?: string
  features: {
    globals?: string[]
    stack_globals?: string[]
    op_counts?: Record<string, number>
    total_size_bytes?: number
    format?: string
    split?: string
    provenance?: string
    extraction_notes?: string[]
    archive_format?: string
    contains_executable_code?: boolean
    lambda_details?: unknown[]
    remediation?: string
  }
}

export interface PhaseSnapshot {
  phase_id: number
  name: string
  commit: string
  timestamp: string
  metrics: Record<Outcome, number>
  records: Telemetry[]
}

export interface Run {
  run_id: string
  name: string
  timestamp: string
  git_commit: string
  environment_info: string
  total_samples: number
  records: Telemetry[]
  metrics?: Record<Outcome, number>
  accuracy?: number
  status?: 'PASSED' | 'NEEDS_REVIEW'
  phases?: PhaseSnapshot[]
}

export function classify(r: Telemetry): Outcome {
  const exp = String(r.expected || '').trim().toUpperCase()
  if (exp === 'UNLABELED' || exp === 'UNKNOWN' || !exp) return 'UNKNOWN'
  if (r.verdict === 'ERROR' || r.error) return 'ERR'
  if (r.verdict === 'TIMEOUT') return 'TIMEOUT'
  if (r.verdict === 'UNKNOWN' || !r.verdict) return 'UNKNOWN'
  if (exp === 'MALICIOUS' && (r.verdict === 'MALICIOUS' || r.verdict === 'SUSPICIOUS')) return 'TP'
  if (exp === 'BENIGN' && r.verdict === 'BENIGN') return 'TN'
  if (exp === 'BENIGN' && r.verdict === 'SUSPICIOUS') return 'REVIEW'
  if (exp === 'BENIGN' && r.verdict === 'MALICIOUS') return 'FP'
  if (exp === 'MALICIOUS' && r.verdict === 'BENIGN') return 'FN'
  return 'UNKNOWN'
}

export function matrix(records: Telemetry[]): Record<Outcome, number> {
  const m: Record<Outcome, number> = { TP: 0, TN: 0, FP: 0, FN: 0, REVIEW: 0, ERR: 0, TIMEOUT: 0, UNKNOWN: 0 }
  for (const r of records || []) {
    m[classify(r)]++
  }
  return m
}

export interface ClusterModelDetail {
  name: string
  sample_id: string
  count: number
  expected: string
  verdict: string
  summary: string
  source_run: string
  uploaded_by: string
  record: Telemetry
}

export function clusters(records: Telemetry[]) {
  const groups = new Map<string, {
    token: string
    outcome: Outcome
    count: number
    models: ClusterModelDetail[]
    recommendation: string
  }>()

  ;(records || []).forEach(r => {
    const outcome = classify(r)
    if (!['FP', 'FN', 'ERR'].includes(outcome)) return
    const tokens = outcome === 'ERR'
      ? [r.error || r.summary?.slice(0, 90) || 'Sandbox / Parser Runtime Error']
      : [...new Set([
          ...((r.features?.globals || []).filter(g => !g.startsWith('collections.') && !g.startsWith('torch.FloatStorage') && !g.startsWith('torch.LongStorage') && !g.startsWith('torch._utils.'))),
          ...(r.features?.stack_globals || []),
          (r.summary || 'Unknown signature').slice(0, 90)
        ])]

    for (const token of tokens.length ? tokens : ['archive / unknown signature']) {
      const key = `${outcome}:${token}`
      const recText = outcome === 'ERR'
        ? 'Environment or container resource error — verify pip dependencies (onnx, h5py, jinja2) and Docker memory limits.'
        : outcome === 'FP'
          ? 'False Positive on benign model — review safe import context or vendor operator domain before adjusting allowlist.'
          : 'False Negative on malicious model — inspect archive config / gadget chain and add a Stage 3 detection signature.'

      const g = groups.get(key) || {
        token,
        outcome,
        count: 0,
        models: [],
        recommendation: recText
      }
      g.count++
      const existingModel = g.models.find(m => m.name === r.model_name && m.sample_id === r.sample_id)
      if (existingModel) {
        existingModel.count++
      } else {
        g.models.push({
          name: r.model_name,
          sample_id: r.sample_id,
          count: 1,
          expected: r.expected,
          verdict: r.verdict,
          summary: r.summary || (r.features?.globals || []).join(', ') || 'No summary details',
          source_run: r.source_run || 'Evaluation Run',
          uploaded_by: r.uploaded_by || 'Teammate',
          record: r
        })
      }
      groups.set(key, g)
    }
  })
  return [...groups.values()].sort((a, b) => b.count - a.count)
}

export function parseTelemetry(raw: string, sourceRunName = 'Batch Upload'): Telemetry[] {
  const lowerSource = sourceRunName.toLowerCase()
  const inferredUploader = lowerSource.includes('sandesh')
    ? 'Sandesh'
    : lowerSource.includes('manoj')
      ? 'Manoj'
      : lowerSource.includes('pranav')
        ? 'Sai Pranav'
        : lowerSource.includes('saarthak')
          ? 'Saarthak'
          : 'Team'

  return raw
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l.startsWith('{') && l.endsWith('}'))
    .map(line => {
      const r = JSON.parse(line)
      const feats = r.features || {}
      const rawExp = String(r.expected ?? '').toUpperCase().trim()
      const expected: ExpectedLabel =
        rawExp === 'MALICIOUS' ? 'MALICIOUS' : rawExp === 'BENIGN' ? 'BENIGN' : 'UNLABELED'

      const latS = r.latency_s !== undefined && r.latency_s !== null
        ? Number(r.latency_s)
        : r.latency_ms !== undefined && r.latency_ms !== null
          ? Number(r.latency_ms) / 1000.0
          : 0.012

      return {
        sample_id: String(r.sample_id || r.sha256 || ''),
        model_name: String(r.model_name || 'unknown'),
        git_commit: String(r.git_commit || 'eae83f1'),
        expected,
        verdict: ((v => v === 'CLEAN' ? 'BENIGN' : (v === 'REVIEW' || v.includes('SUSP')) ? 'SUSPICIOUS' : ['MALICIOUS', 'BENIGN', 'SUSPICIOUS', 'ERROR', 'TIMEOUT', 'UNKNOWN'].includes(v) ? v : 'UNKNOWN')(String(r.verdict || '').toUpperCase().trim())) as Verdict,
        confidence: String(r.confidence || (expected === 'UNLABELED' ? 'MEDIUM' : 'HIGH')),
        summary: String(r.summary || r.reason || ''),
        latency_s: Number.isFinite(latS) && latS >= 0 ? latS : 0.012,
        error: r.error || null,
        source_run: String(r.source_run || sourceRunName),
        uploaded_by: String(r.uploaded_by || inferredUploader),
        features: {
          ...feats,
          globals: Array.isArray(feats.globals) ? feats.globals : [],
          stack_globals: Array.isArray(feats.stack_globals) ? feats.stack_globals : [],
          op_counts: feats.op_counts && typeof feats.op_counts === 'object' ? feats.op_counts : {},
          total_size_bytes: Number(feats.total_size_bytes || 0),
          format: String(r.format || feats.format || 'PICKLE'),
          split: String(r.split || feats.split || 'dev'),
          provenance: String(r.provenance || feats.provenance || 'in-the-wild'),
          extraction_notes: Array.isArray(feats.extraction_notes) ? feats.extraction_notes.slice(0, 3) : [],
          archive_format: feats.archive_format,
        },
      }
    })
}
