#!/usr/bin/env python3
"""Hash and statically profile local models; delegate execution to a Docker dispatcher.

No artifact is deserialized in this process. Dispatcher must expose
    detonate_in_container(path: str) -> dict
with verdict, summary, confidence and optional error fields. Run only with a trusted
local dispatcher. Without one, records are ERROR, never an invented clean verdict.
"""
import argparse
import hashlib
import importlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import pickletools
import subprocess
import time
import zipfile

MAX_STATIC_BYTES = 32 * 1024 * 1024

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''): digest.update(chunk)
    return digest.hexdigest()

def get_detonator():
    try:
        candidate = getattr(importlib.import_module('container_dispatcher'), 'detonate_in_container')
        if callable(candidate): return candidate
    except (ImportError, AttributeError): pass
    return None

def profile_pickle(payload):
    counts, globals_, stack_globals, strings, memo = {}, [], [], [], {}
    partial = None
    try:
        for op, arg, pos in pickletools.genops(payload):
            counts[op.name] = counts.get(op.name, 0) + 1
            if op.name == 'GLOBAL': globals_.append(str(arg).replace(' ', '.'))
            if op.name in ('UNICODE', 'BINUNICODE', 'SHORT_BINUNICODE', 'BINUNICODE8'):
                strings.append(arg)
            elif op.name in ('BINPUT', 'LONG_BINPUT', 'PUT') and strings:
                memo[int(arg)] = strings[-1]
            elif op.name == 'MEMOIZE' and strings:
                memo[len(memo)] = strings[-1]
            elif op.name in ('BINGET', 'LONG_BINGET', 'GET') and int(arg) in memo:
                strings.append(memo[int(arg)])
            elif op.name == 'STACK_GLOBAL' and len(strings) >= 2:
                stack_globals.append('.'.join(strings[-2:])); strings = []
    except Exception as exc:
        partial = type(exc).__name__
    return dict(globals=sorted(set(globals_)), stack_globals=sorted(set(stack_globals)), op_counts=counts, partial_parse_error=partial)

def extract_features(path):
    features = dict(total_size_bytes=path.stat().st_size, globals=[], stack_globals=[], op_counts={}, extraction_notes=[])
    payloads = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            budget = MAX_STATIC_BYTES
            for info in archive.infolist():
                if info.is_dir() or not info.filename.endswith(('.pkl', '.pickle')): continue
                if info.file_size > budget:
                    features['extraction_notes'].append('Static extraction budget exceeded: ' + info.filename)
                    continue
                with archive.open(info) as stream: payloads.append(stream.read(info.file_size))
                budget -= info.file_size
        features['archive_format'] = 'zip'
    elif path.suffix.lower() == '.7z':
        # Hashing still covers all bytes; never extract an archive to the host filesystem.
        features['archive_format'] = '7z'
        features['extraction_notes'].append('7z static opcode extraction unsupported; inspect inside the Docker dispatcher.')
    else:
        with open(path, 'rb') as stream: payloads.append(stream.read(MAX_STATIC_BYTES))
        if path.stat().st_size > MAX_STATIC_BYTES: features['extraction_notes'].append('Static profile limited to first 32 MB.')
    for payload in payloads:
        result = profile_pickle(payload)
        features['globals'].extend(result['globals'])
        features['stack_globals'].extend(result['stack_globals'])
        for op, count in result['op_counts'].items(): features['op_counts'][op] = features['op_counts'].get(op, 0) + count
        if result['partial_parse_error']: features['extraction_notes'].append('Partial pickle profile: ' + result['partial_parse_error'])
    features['globals'] = sorted(set(features['globals']))
    features['stack_globals'] = sorted(set(features['stack_globals']))
    features['stack_global_resolution'] = 'Best-effort static token pairing; not a full pickle VM.'
    return features

def _worker(path, pipe):
    try:
        detonator = get_detonator()
        if detonator is None: raise RuntimeError('Docker dispatcher unavailable; no model was executed.')
        result = detonator(path)
        if not isinstance(result, dict): raise TypeError('Dispatcher must return a verdict dictionary.')
        pipe.send(result)
    except Exception as exc:
        pipe.send(dict(verdict='ERROR', confidence='LOW', summary=str(exc), error=type(exc).__name__))
    finally: pipe.close()

def detonate(path, timeout):
    ctx = mp.get_context('spawn')
    receive, send = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_worker, args=(str(path.resolve()), send))
    process.start(); send.close()
    try:
        if receive.poll(timeout):
            try: return receive.recv()
            except EOFError: return dict(verdict='ERROR', confidence='LOW', summary='Dispatcher exited without telemetry.', error='DispatcherCrash')
        return dict(verdict='TIMEOUT', confidence='LOW', summary=f'Dispatcher exceeded {timeout:.1f}s. Dispatcher must enforce container cleanup.', error='TimeoutError')
    finally:
        if process.is_alive(): process.terminate()
        process.join(timeout=2)
        if process.is_alive(): process.kill(); process.join()
        receive.close()

def evaluate(path, expected, commit, timeout):
    started = time.monotonic()
    # Integrity is computed before any static parsing or dispatcher invocation.
    sample_id = sha256_file(path)
    record = dict(sample_id=sample_id, model_name=path.name, git_commit=commit, expected=expected, verdict='ERROR', confidence='LOW', summary='', error=None, features={'total_size_bytes':path.stat().st_size})
    try:
        record['features'] = extract_features(path)
        result = detonate(path, timeout)
        if result.get('verdict') not in ('MALICIOUS','BENIGN','SUSPICIOUS','ERROR','TIMEOUT'): raise ValueError('Invalid dispatcher verdict')
        record.update({key:result[key] for key in ('verdict','confidence','summary','error') if key in result})
        if record['confidence'] not in ('HIGH','MEDIUM','LOW'): record['confidence'] = 'LOW'
    except Exception as exc:
        record.update(verdict='ERROR', summary=str(exc), error=type(exc).__name__)
    record['latency_s'] = round(time.monotonic() - started, 6)
    return record

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--expected', choices=['BENIGN','MALICIOUS','UNKNOWN'], default='UNKNOWN')
    parser.add_argument('--output', type=Path, default=Path('telemetry.jsonl'))
    parser.add_argument('--timeout', type=float, default=15)
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    if not args.directory.is_dir(): parser.error('directory must exist')
    if not 0 < args.timeout <= 120: parser.error('timeout must be between 0 and 120 seconds')
    try: commit = subprocess.check_output(['git','rev-parse','--short','HEAD'], stderr=subprocess.DEVNULL, text=True).strip()
    except Exception: commit = 'unknown'
    seen = set()
    if args.resume and args.output.exists():
        for line in args.output.read_text().splitlines():
            try: seen.add(json.loads(line)['sample_id'])
            except (ValueError, KeyError): parser.error('resume output has an incomplete or invalid line; repair it before resuming')
    paths = sorted(p for p in args.directory.rglob('*') if p.is_file() and p.suffix.lower() in ('.pkl','.pickle','.pt','.pth','.zip','.7z'))
    with args.output.open('a' if args.resume else 'w') as out:
        for path in paths:
            try:
                if args.resume and sha256_file(path) in seen: continue
                record = evaluate(path, args.expected, commit, args.timeout)
                out.write(json.dumps(record) + '\n'); out.flush(); os.fsync(out.fileno())
                print(f"{record['verdict']:10} {path.name}")
            except OSError as exc: print(f'Cannot read {path.name}: {type(exc).__name__}')

if __name__ == '__main__': main()
