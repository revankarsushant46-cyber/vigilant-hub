CREATE TABLE "eval_records" (
	"id" serial PRIMARY KEY,
	"run_id" text NOT NULL,
	"sample_hash" text NOT NULL,
	"model_name" text NOT NULL,
	"expected_label" text NOT NULL,
	"verdict" text NOT NULL,
	"confidence" text NOT NULL,
	"latency_s" double precision NOT NULL,
	"error_type" text,
	"summary" text NOT NULL,
	"features_json" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "runs" (
	"run_id" text PRIMARY KEY,
	"timestamp" timestamp with time zone DEFAULT now() NOT NULL,
	"git_commit" text NOT NULL,
	"environment_info" text NOT NULL,
	"total_samples" integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX "idx_eval_records_run_id" ON "eval_records" ("run_id");--> statement-breakpoint
CREATE INDEX "idx_eval_records_verdict" ON "eval_records" ("verdict");--> statement-breakpoint
ALTER TABLE "eval_records" ADD CONSTRAINT "eval_records_run_id_runs_run_id_fkey" FOREIGN KEY ("run_id") REFERENCES "runs"("run_id") ON DELETE CASCADE;