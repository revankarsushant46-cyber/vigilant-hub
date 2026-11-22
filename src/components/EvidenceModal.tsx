import { X, ShieldAlert, Code } from 'lucide-react';

export function EvidenceModal({ record, onClose }: { record: any; onClose: () => void }) {
  if (!record) return null;

  const td = record.features ?? record.technical_details ?? {};
  const scan = td.keras_scan ?? {};
  const lambda = td.lambda_details?.[0] ?? scan.lambda_details?.[0] ?? record.lambda_details?.[0];
  const staticInfo = td.static ?? {};
  const remediation = td.remediation ?? scan.remediation ?? record.remediation ?? (staticInfo.summary ? `Static check: ${staticInfo.summary}` : 'Inspect artifact manually or run in isolated sandbox before loading.');

  return (
    <div
      onClick={onClose}
      style={{
        position: 'fixed', inset: 0, zIndex: 1000,
        background: 'rgba(0,0,0,0.55)',
        backdropFilter: 'blur(8px)', WebkitBackdropFilter: 'blur(8px)',
        display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24,
      }}
    >
      <div
        className="panel"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 800, width: '100%', maxHeight: '85vh', overflow: 'auto' }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <ShieldAlert color="#d97706" size={24} />
            <h2 style={{ margin: 0 }}>{record.model_name ?? 'Unknown model'}</h2>
          </div>
          <button className="button" onClick={onClose} aria-label="Close"><X size={20} /></button>
        </div>

        <div style={{ background: '#fffbeb', border: '1px solid #fcd34d', padding: 15, borderRadius: 8, margin: '16px 0', color: '#92400e' }}>
          <strong>⚠️ Needs Review: Contains executable code</strong>
          <p style={{ marginTop: 8, fontSize: 12 }}>{remediation}</p>
        </div>

        {lambda ? (
          <div>
            <h3><Code size={16} style={{ display: 'inline', marginRight: 6 }} />Disassembly Evidence</h3>
            <pre className="features-code" style={{ maxHeight: 300, overflow: 'auto', background: '#1e293b', color: '#e2e8f0', padding: 15, borderRadius: 6 }}>
              {lambda.dis || 'No disassembly available.'}
            </pre>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 15, marginTop: 15 }}>
              <div>
                <h4 style={{ fontSize: 12, marginBottom: 5 }}>Names (co_names)</h4>
                <pre className="features-code">{JSON.stringify(lambda.co_names ?? [], null, 2)}</pre>
              </div>
              <div>
                <h4 style={{ fontSize: 12, marginBottom: 5 }}>Constants (co_consts)</h4>
                <pre className="features-code">{JSON.stringify(lambda.co_consts ?? [], null, 2)}</pre>
              </div>
            </div>
          </div>
        ) : (
          <div>
            <p className="muted" style={{ marginBottom: 10 }}>{record.summary ?? record.reason ?? 'No detailed bytecode provided.'}</p>
            {Boolean(staticInfo.summary || td.decided_by || (td.globals && td.globals.length > 0) || (td.stack_globals && td.stack_globals.length > 0)) && (
              <pre className="features-code" style={{ maxHeight: 280, overflow: 'auto', background: '#1e293b', color: '#e2e8f0', padding: 14, borderRadius: 6 }}>
                {JSON.stringify(
                  {
                    decided_by: td.decided_by,
                    static: td.static,
                    escalation: td.escalation,
                    globals: td.globals,
                    stack_globals: td.stack_globals,
                    findings: scan.findings ?? td.findings,
                  },
                  null,
                  2
                )}
              </pre>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
