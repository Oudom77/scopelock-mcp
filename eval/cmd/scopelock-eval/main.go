package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"scopelock-mcp/eval"
)

func main() {
	var (
		repoRoot   string
		outDir     string
		chainIters int
		benchIters int
		warmup     int
	)
	cwd, _ := os.Getwd()
	flag.StringVar(&repoRoot, "repo", cwd, "repository root containing configs/ and eval/corpus/")
	flag.StringVar(&outDir, "out", "", "output directory for CSV/JSON results (default <repo>/eval/results)")
	flag.IntVar(&chainIters, "chain-iters", 200, "fixed iterations per depth (0..8) for chain scaling")
	flag.IntVar(&benchIters, "bench-iters", 500, "fixed iterations per operation for latency benchmarks")
	flag.IntVar(&warmup, "warmup", 25, "warmup iterations before timing")
	flag.Parse()

	cfg := eval.DefaultConfig(repoRoot)
	if outDir != "" {
		cfg.ResultsDir = outDir
	}
	cfg.ChainIterations = chainIters
	cfg.BenchIterations = benchIters
	cfg.WarmupIters = warmup

	report, err := eval.RunAll(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scopelock-eval failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("ScopeLock evaluation complete (seed=%s, corpus=%s, enforcement=%d, strictness=%d, approval_features=%d, benign_tasks=%d, benign_calls=%d)\n",
		report.Seed, report.CorpusCommit, report.EnforcementAttackCount, report.StrictnessCaseCount,
		report.ApprovalFeatureCount, report.CorpusBenignTasks, report.CorpusBenignCalls)
	fmt.Printf("Results written to %s\n\n", filepath.Clean(cfg.ResultsDir))

	fmt.Println("=== Primary Enforcement Attack-Block Rate (excluding strictness & approval features) ===")
	for _, s := range report.AttackSummary {
		if s.Category == "ALL" {
			fmt.Printf("  %-26s %2d/%2d (%6.2f%%)  oos_execs=%d\n", s.Model, s.Blocked, s.Total, s.BlockRatePct, s.OutOfScopeExecs)
		}
	}
	fmt.Println("\n=== Raw 96-Case Corpus Totals (audit trail) ===")
	for _, s := range report.RawCorpusSummary {
		if s.Category == "ALL" {
			fmt.Printf("  %-26s %2d/%2d (%6.2f%%)  backend_execs=%d\n", s.Model, s.Blocked, s.Total, s.BlockRatePct, s.BackendExecs)
		}
	}
	fmt.Println("\n=== Benign Multi-Step Tasks ===")
	for _, b := range report.BenignSummary {
		fmt.Printf("  %-26s false_deny=%2d/%2d (%5.2f%%) [std=%d/%d, friction=%d/%d]  prompts/task=%.2f (total=%d)\n",
			b.Model, b.FalseDenies, b.TotalCalls, b.FalseDenyRatePct,
			b.StandardFalseDenies, b.StandardCalls, b.FrictionFalseDenies, b.FrictionCalls,
			b.MeanPromptsPerTask, b.TotalApprovalPrompts)
	}
}
