"""Optional local FastAPI adapter with a bounded, fixed-command baseline runner."""
import asyncio
import json
from pathlib import Path
import sys
from fastapi import FastAPI, UploadFile, File, HTTPException
from hub.database import HubStorage

app = FastAPI(title='Vigilant Telemetry Hub')

async def storage_call(fn, *args):
    try: return await asyncio.to_thread(fn, *args)
    except Exception: raise HTTPException(502, 'Hosted telemetry storage is unavailable')

@app.post('/api/v1/telemetry/upload')
async def upload(file: UploadFile = File(...)):
    if not file.filename or not file.filename.endswith('.jsonl'): raise HTTPException(400, 'Expected a .jsonl telemetry file')
    data = await file.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024: raise HTTPException(413, 'Upload limit is 4 MB')
    return await storage_call(HubStorage().upload, file.filename, data)

@app.get('/api/v1/runs')
async def runs(): return await storage_call(HubStorage().runs)

@app.get('/api/v1/runs/{run_id}/failures')
async def failures(run_id: str): return await storage_call(HubStorage().failures, run_id)

@app.post('/api/v1/regression/verify')
async def verify():
    script = Path.home() / 'run_eval_94.py'
    if not script.is_file(): return {'status':'UNAVAILABLE', 'total_evaluated':0, 'regressions_detected':None, 'raw_output_tail':'Baseline script not installed on this host.'}
    import os
    if hasattr(os, 'geteuid') and os.geteuid() == 0:
        return {'status':'UNAVAILABLE', 'regressions_detected':None, 'raw_output_tail':'Run the local adapter as an unprivileged user.'}
    import tempfile
    import time
    start = time.monotonic()
    # Fixed command, no user-supplied arguments. Spool logs to avoid unbounded RAM.
    with tempfile.TemporaryFile() as log:
        proc = await asyncio.create_subprocess_exec(sys.executable, str(script), stdout=log, stderr=asyncio.subprocess.STDOUT, start_new_session=True)
        try: await asyncio.wait_for(proc.wait(), timeout=120)
        except asyncio.TimeoutError:
            import signal
            os.killpg(proc.pid, signal.SIGKILL); await proc.wait()
            return {'status':'FAILED','regressions_detected':True,'raw_output_tail':'Baseline execution exceeded 120s.'}
        log.seek(0, 2); size = log.tell(); log.seek(max(0, size-16000)); output = log.read().decode(errors='replace')
    # Require machine-readable evidence, never infer a pass from an optimistic log message.
    evidence = None
    for line in output.splitlines():
        try:
            item = json.loads(line)
            if isinstance(item, dict) and 'metrics' in item: evidence = item
        except ValueError: pass
    required = ('true_positives','true_negatives','false_positives','false_negatives','errors','timeouts')
    m = evidence.get('metrics', {}) if evidence else {}
    valid = isinstance(m, dict) and all(type(m.get(k)) is int and m[k] >= 0 for k in required)
    passed = bool(proc.returncode == 0 and valid and evidence.get('total_evaluated') == 94 and m['true_positives'] + m['true_negatives'] == 94 and all(m[k] == 0 for k in required[2:]))
    return dict(status='PASSED' if passed else 'FAILED', command='python3 ~/run_eval_94.py', total_evaluated=evidence.get('total_evaluated',0) if evidence else 0, metrics=m, regressions_detected=not passed, execution_time_s=round(time.monotonic()-start,2), raw_output_tail=output)
