import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {classify, matrix, clusters, parseTelemetry} from '../src/lib/telemetry.ts';

test('fixture totals account for every sample', () => {
  const records = parseTelemetry(readFileSync(new URL('../hub/tests/fixtures/six_outcomes.jsonl', import.meta.url), 'utf8'));
  assert.deepEqual(matrix(records), {TP:1, TN:1, FP:1, FN:1, REVIEW:0, ERR:1, TIMEOUT:1, UNKNOWN:0});
  assert.equal(Object.values(matrix(records)).reduce((a,b)=>a+b,0), records.length);
});

test('unknown ground truth never counts as correct; suspicious benign is review', () => {
  assert.equal(classify({expected:'UNLABELED', verdict:'BENIGN'}), 'UNKNOWN');
  assert.equal(classify({expected:'BENIGN', verdict:'SUSPICIOUS'}), 'REVIEW');
});

test('parse telemetry preserves zero latency and converts milliseconds', () => {
  const records = parseTelemetry('{"latency_s":0}\n{"latency_ms":250}\n{"latency_s":"bad"}\n{"latency_s":-1}');
  assert.deepEqual(records.map(r=>r.latency_s), [0,.25,.012,.012]);
});

test('duplicate failure tokens in one sample count once', () => {
  const [r] = parseTelemetry('{"expected":"BENIGN","verdict":"MALICIOUS","features":{"globals":["example.token","example.token"],"stack_globals":["example.token"]}}');
  assert.equal(clusters([r]).find(g=>g.token==='example.token').count, 1);
});

test('malformed JSON object is rejected', () => {
  assert.throws(()=>parseTelemetry('{broken}'), SyntaxError);
});
