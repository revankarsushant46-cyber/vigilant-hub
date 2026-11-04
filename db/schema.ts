import { pgTable, text, timestamp, integer, serial, doublePrecision, jsonb, index } from 'drizzle-orm/pg-core'
import type { Telemetry } from '../src/lib/telemetry'
export const runs = pgTable('runs', {
 runId: text('run_id').primaryKey(), timestamp: timestamp('timestamp', {withTimezone: true}).notNull().defaultNow(), gitCommit: text('git_commit').notNull(), environmentInfo: text('environment_info').notNull(), totalSamples: integer('total_samples').notNull(),
})
export const evalRecords = pgTable('eval_records', {
 id: serial('id').primaryKey(), runId: text('run_id').notNull().references(() => runs.runId, {onDelete:'cascade'}), sampleHash: text('sample_hash').notNull(), modelName: text('model_name').notNull(), expectedLabel: text('expected_label').notNull(), verdict: text('verdict').notNull(), confidence: text('confidence').notNull(), latencyS: doublePrecision('latency_s').notNull(), errorType: text('error_type'), summary: text('summary').notNull(), featuresJson: jsonb('features_json').$type<Telemetry['features']>().notNull(),
}, table => [index('idx_eval_records_run_id').on(table.runId), index('idx_eval_records_verdict').on(table.verdict)])
