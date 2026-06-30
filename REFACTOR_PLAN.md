# Refactor Plan — mistral-logger

**Status:** Proposed
**Scope:** Engineering-quality hardening following the security audit and quality evaluation (overall grade: **C+**).
**Goal:** Raise the package to a **B+/A−** production-ready state without regressing the 191-test suite or the security posture.

This plan is organized into **4 phases**, ordered so that earlier phases unblock later ones and so that the highest-impact, lowest-risk work ships first. Each task lists the audit finding it addresses, the affected files, concrete acceptance criteria, and an effort estimate (S < 1 day, M = 1–3 days, L = 3–5 days).

---

## Current State (post-security-fix baseline)

| Metric | Value |
|---|---|
| Source LOC | ~3,700 |
| Test LOC | ~3,000 |
| Test count | 191 passing, 0 failing |
| Coverage | 84.5% |
| Race detector | clean |
| Dependencies | `testify`, `yaml.v3` |

**Per-dimension scores from the audit:** Architecture 2/5 · API design 3/5 · Concurrency 2/5 · Error handling 2/5 · Observability 2/5 · Testing 3/5 · Dependencies 5/5 · Production readiness 2/5 · Documentation 3/5 · Performance 3/5.

---

## Phase 1 — Correctness Fixes (no API breaks)

*Goal: eliminate the active defects (memory leak, missing webhook, leaky goroutines) without changing any public signature.*

### 1.1 Implement `WebhookOutput.WriteAlert`
**Audit ref:** Top-10 #1; `output.go:871` returns `fmt.Errorf("webhook not implemented")`. The documented alert-delivery path is non-functional.
**Effort:** M

- Replace the stub with a real `http.Client` POST of a JSON-serialized `Alert`.
- Add per-client fields: `httpClient *http.Client`, `timeout time.Duration`, `maxRetries int`, `url *url.URL` (pre-parsed in the constructor).
- Retry on 429/5xx with exponential backoff (`time.After`); do **not** retry on 4xx.
- Honor `context.Context` once Phase 2.1 lands (do the wiring then; for now accept a hardcoded timeout).
- Redact the payload via the existing `Redactor` before sending.
- Validate the URL is HTTPS in `NewWebhookOutput` (return `error`); the `Config.Validate` check already covers the config path.
- **Acceptance:**
  - New tests in `output_test.go` using `httptest.NewTLSServer`: success path, 500-retries-then-succeeds, 400-no-retry, timeout, dropped-connection.
  - `TestWebhookOutputWriteAlertStub` is replaced by `TestWebhookOutputPostsAlert`.
  - No caller of `NewWebhookOutput` needs to change.

### 1.2 Prune `DetectionState` maps (fix the memory leak)
**Audit ref:** Top-10 #2; `detector.go:27-29, 396-443`. `IPFailures`/`IPRequestCount`/`UserFailures` accumulate distinct IP keys forever; under spoofed-source DDoS the map grows unbounded.
**Effort:** M

- After pruning timestamps in `RecordFailure`/`RecordRequest`, if the resulting slice is empty, **delete the key** from the map (`delete(s.IPFailures, ip)`).
- Add a background sweeper goroutine on the `Detector` that runs every `sweepInterval` (default 1 min, configurable on `DetectionConfig`) and drops entries whose newest timestamp is older than 2× the longest rule window.
- Cap the map size (configurable `MaxTrackedIPs`, default 100k); when full, evict oldest entries (LRU by newest-timestamp).
- Export `DetectionState.Stats()` returning `{TrackedIPs, TrackedUsers, PrunedKeys}` for observability.
- **Acceptance:**
  - `TestDetectionStateDeletesEmptyKeys` — an IP that fails once and ages out is gone from the map.
  - `TestDetectionStateCapsTrackedIPs` — inserting `MaxTrackedIPs+1` distinct IPs keeps the map at the cap.
  - New `-race` test driving the sweeper concurrently with `RecordFailure`.

### 1.3 Track detached goroutines; make `Flush` durable
**Audit ref:** Top-10 #4; `output.go:765,769` (fire-and-forget `compressFile`/`cleanupOldFiles`); `buffer.go:289` (`Flush` returns when channel is empty, not when writes finish).
**Effort:** M

- Add a `sync.WaitGroup` to `FileOutput` for compression/cleanup goroutines; `FileOutput.Close` waits on it.
- `Buffer.Flush` currently polls `len(b.entries) == 0`. Replace with a "generation" mechanism: each `Log` increments an in-flight counter; `worker` decrements after `output.Write` returns; `Flush` waits for `inFlight == 0 && len(entries) == 0`.
- Document the new guarantee: "`Flush` returns when every accepted entry has been handed to `output.Write` (it does **not** guarantee `fsync`)."
- Add `FileOutput.Sync` to the close path so `Stop` flushes to disk.
- **Acceptance:**
  - `TestBufferFlushWaitsForInProgressWrite` — inject a slow `fakeOutput.Write` (50 ms sleep); assert `Flush` doesn't return until the write completes.
  - `TestFileOutputCloseWaitsForCompression` — start rotation+compression, close immediately, assert no `.gz.tmp`-style leftovers.

### 1.4 Remove `init()` side effects
**Audit ref:** Top-10 #5; `logger.go:531`. Importing the package starts a goroutine pool if `SERVICE_NAME` or `MISTRAL_API_KEY` are set — surprising for a library.
**Effort:** S

- Delete the `init()` function.
- Keep `GetDefaultLogger()` lazy + `sync.Once`; document that callers must call it explicitly.
- Add a `Must(logger, error)` convenience helper that panics on error (for `main` packages that *want* fatal-on-startup).
- **Acceptance:**
  - New test asserting that `import "github.com/.../logger"` alone does not start any goroutine (count `runtime.NumGoroutine()` before/after in a fresh process — or simpler: assert no `defaultLogger` was created when only `SERVICE_NAME` is set and `GetDefaultLogger` is never called).
  - Update README to show explicit initialization.

### 1.5 Use the sentinel errors (or delete them)
**Audit ref:** Top-10 #6; `mistral_client.go:579-581` declares `ErrAPIKeyRequired`/`ErrRateLimited`/`ErrAPIError` but `NewMistralClient` uses `fmt.Errorf("Mistral API key is required")` instead — callers can't `errors.Is`.
**Effort:** S

- Wrap the sentinels everywhere they apply: `fmt.Errorf("mistral: %w", ErrAPIKeyRequired)`.
- Add a `type RetryableError struct{ ... }` (or `IsRetryable(err) bool`) classifying 429/5xx as retryable, 4xx as terminal.
- Use `ErrRateLimited` from `RateLimiter` when applicable and `ErrAPIError` for non-2xx responses in `postRequest`.
- Delete any sentinel that genuinely has no producer.
- **Acceptance:**
  - `TestErrorsIsClassification`: `errors.Is(err, logger.ErrAPIKeyRequired)` returns true for the relevant path.
  - `TestIsRetryable` covers 429, 503, 400.

### 1.6 Stop `panic`ing in library code
**Audit ref:** Honorable mention; `logger.go:245, 527` (`Fatal` panics). Libraries should not crash the host.
**Effort:** S

- Change `(*Logger).Fatal` to log at `LevelFatal` and **return** (not panic). Provide a separate `(*Logger).Panic(level, msg)` for callers who want the old behavior.
- Rename the package-level `Fatal` to `FatalPanic` (or keep `Fatal` but document it panics, and add `LogFatal` that doesn't). Prefer: package `Fatal` delegates to the method, which now panics only if a `PanicOnFatal` option is set (default false).
- **Acceptance:** existing tests updated; new test confirms default `Fatal` does not panic.

---

## Phase 2 — API Modernization (breaking changes, batched)

*Goal: bring the API in line with modern Go conventions. These are breaking changes — batch them into a single `v0.2.0` release with a migration guide.*

### 2.1 Thread `context.Context` through the API
**Audit ref:** Top-10 #3; no `context.Context` anywhere in the codebase.
**Effort:** L

- Add `ctx context.Context` as the first parameter of every blocking public method:
  - `Logger.Log(ctx, …)` — wait, `Log` shouldn't block. Apply `ctx` only where blocking is possible: `Logger.Flush(ctx)`, `Logger.Sync(ctx)`, `Logger.Stop(ctx)`.
  - `MistralClient.SendLogs(ctx, entries)`, `AnalyzeForAttacks(ctx, entry)`, `postRequest(ctx, …)`.
  - `RateLimiter.Wait(ctx)` — select on `ctx.Done()`.
  - `Buffer.Flush(ctx)`, `Buffer.Stop(ctx)` (the latter cancels workers and waits).
  - `Detector` sweeps take a ctx.
- Use `http.NewRequestWithContext(ctx, …)` in `postRequest`.
- Workers read a single `ctx` stored on the `Buffer` (set at `Start(ctx)`); select on `ctx.Done()` as an alternative to `stopChan`.
- **Acceptance:**
  - `TestPostRequestRespectsContextCancel` — a hung server + cancelled ctx returns within 100 ms.
  - `TestRateLimiterWaitCancel` — `Wait(cancelledCtx)` returns `<-ctx.Done()` immediately.
  - `TestBufferStopWithContext` — `Stop(ctx)` returns even if a worker is wedged.
  - All existing tests updated (mostly mechanical: add `context.Background()`).

### 2.2 Replace `NewBuffer`'s 6 positional params with options
**Audit ref:** Top-10 #8; `buffer.go:101` — `NewBuffer(size, workers, output, detector, batchSize, batchTimeout)` is easy to misuse.
**Effort:** S

- Introduce `type BufferOption func(*Buffer)` with helpers `WithSize(n)`, `WithWorkers(n)`, `WithBatchSize(n)`, `WithFlushInterval(d)`, `WithOutput(h)`, `WithDetector(h)`.
- Keep `NewBuffer(output, detector, opts ...BufferOption)` (required deps first, options after).
- Internally build from `BufferConfig` — the config-struct constructor stays as `NewBufferFromConfig(cfg BufferConfig, output, detector)`.
- **Acceptance:** new options tests; old call sites in `logger.go` updated.

### 2.3 Implement `BlockOnFull` (backpressure)
**Audit ref:** Honorable mention; `BufferConfig.BlockOnFull` exists (`config.go:224`) but is unused.
**Effort:** S

- In `Buffer.Log`, when full: if `BlockOnFull`, do a blocking `select` on `entries <- entry` and `stopChan` (no `default`); otherwise drop as today.
- Default stays false (drop) for backwards compatibility; document the tradeoff.
- **Acceptance:** `TestBufferBlockOnFull` — fills buffer, asserts a second `Log` blocks, then drains and asserts it completes.

---

## Phase 3 — Structural Refactor

*Goal: split the god-package for navigability, independent testing, and clearer dependency direction.*

### 3.1 Split `pkg/logger` into subpackages
**Audit ref:** Top-10 #7; `output.go` is 933 lines holding 5 outputs + rotation + gzip + redaction + webhook.
**Effort:** L

Proposed layout:

```
pkg/
  logger/              # public façade + types + Config
    logger.go
    config.go
    types.go           # Level, LogEntry, Alert, Field, Fields
    context.go
  logger/output/       # OutputManager + Console/File/Webhook
    manager.go
    console.go
    file.go
    rotate.go          # rotateFile, compressFile, cleanupOldFiles
    webhook.go
    redactor.go
  logger/buffer/       # async Buffer + metrics
    buffer.go
    metrics.go
  logger/detect/       # Detector, rules, DetectionState
    detector.go
    rules.go
    state.go
  logger/mistral/      # MistralClient + rate limiter + sanitizer
    client.go
    rate.go
    sanitize.go
    types.go           # ChatCompletion*
```

- The `logger` package re-exports the key types (`type Detector = detect.Detector`, etc.) so existing callers compile unchanged where reasonable; mark moved types with deprecation comments if not aliased.
- Internal interfaces (`OutputHandler`, `DetectorHandler`) move to the package that owns them; the `logger` façade depends downward.
- **Acceptance:**
  - `go build ./...` clean; `go vet ./...` clean.
  - Import graph: `logger` imports the four subpackages; subpackages do **not** import `logger` (verify with `go list -deps`).
  - All 191+ tests still pass; new tests land in the relevant subpackage.

### 3.2 Move test helpers/mocks to `internal/testutil`
**Effort:** S (do alongside 3.1)

- `fakeOutput`, `fakeDetector`, and the `newTestLogger` helper are duplicated across test files; consolidate into `pkg/logger/internal/testutil`.

---

## Phase 4 — Quality of Life

### 4.1 CLI tests
**Audit ref:** Top-10 #9; `cmd/mistral-logger/main.go` has 245 LOC, 11 `os.Exit` calls, and zero tests.
**Effort:** M

- Extract pure logic from `main()` into testable functions in a new `cmd/mistral-logger/app.go`:
  - `parseFlags(args []string) (*cliConfig, error)`
  - `buildConfig(flags, loaded *Config) *Config`
  - `validateInputPath(cwd, p string) error`
  - `run(ctx context.Context, cfg *cliConfig) error` — orchestrates, returns error instead of `os.Exit`.
- `main()` becomes: parse → `run(ctx)` → `if err != nil { os.Exit(1) }`.
- Tests cover: flag parsing, config merging, input-path validation (escape detection), end-to-end stdin→file (using a temp file and asserting content + that detection produced an alert).
- **Acceptance:** `go test ./cmd/...` reports ≥ 80% coverage on `app.go`.

### 4.2 Performance: reduce hot-path allocations
**Audit ref:** Top-10 #10; `With*` deep-copies the map, `Log()` re-copies into `entry.Fields`, `RecordFailure` reallocates.
**Effort:** M

- `sync.Pool` for `*LogEntry` (release in the buffer worker after `Write`).
- Replace `[]time.Time` slices in `DetectionState` with a ring buffer per key to avoid per-call allocation in `RecordFailure`/`RecordRequest`.
- In `WithField`/`WithFields`, only allocate the new map when the parent's map is non-empty; otherwise reuse.
- Add `BenchmarkLoggerInfo-8`, `BenchmarkWithField-8`, `BenchmarkDetectorDetect-8`, `BenchmarkRecordFailure-8`.
- **Acceptance:** benchmarks checked in; the `With*` allocation count drops to ≤1 in the empty-parent case (verified with `testing.AllocsPerRun`).

### 4.3 Observability
**Audit ref:** Audit dimension 5 (Observability 2/5).
**Effort:** M

- Promote `BufferMetrics` to a proper `Metrics` struct exposing `LogsProcessed/LogsDropped/AlertsGenerated/AlertsDropped/Errors/InFlight/BufferLen`.
- Add `Logger.Metrics() Metrics` and a `MetricsHandler` interface so callers can wire Prometheus/expvar without a hard dep.
- Replace the ad-hoc `fmt.Fprintf(os.Stderr, …)` calls with a structured `InternalLog` interface (`Debugf`/`Warnf`/`Errorf`) defaulting to `log.New(os.Stderr, …)`; injectable for tests.
- Add a `Status() StatusReport` method returning a snapshot (started? mistral enabled? detector rules loaded? buffer fill %).
- **Acceptance:** `TestMetricsSnapshot` and `TestStatusReport`; the existing stderr-spam tests are migrated to capture the injectable logger.

### 4.4 Documentation
**Audit ref:** Audit dimension 9 (Documentation 3/5).
**Effort:** M

- Add `example_test.go` with 3 runnable examples: basic console logging, file output with redaction, detection + webhook.
- Reconcile README with implementation (remove/flag the parts that were stubs; document the breaking changes from Phase 2).
- Add an "Architecture" section diagramming the façade + subpackages (post-Phase-3).
- Ensure every exported symbol has a godoc comment starting with the symbol name; add `lint` (`golangci-lint` with `golint`/`revive`) to CI.
- **Acceptance:** `golangci-lint run` clean; `go doc github.com/emilo/mistral-logger/pkg/logger` reads well.

### 4.5 CI & tooling
**Effort:** S

- Add `.github/workflows/ci.yml`: `go test -race ./...`, `go vet ./...`, `govulncheck ./...`, `staticcheck ./...`, coverage upload.
- Add `dependabot.yml` for go modules.
- Pin `go 1.22` (or current minor) and update `testify` to latest.
- **Acceptance:** CI green on a PR branch; `govulncheck` reports zero vulnerabilities.

---

## Risk Analysis

| Risk | Mitigation |
|---|---|
| Phase 2 breaks callers | Batch into `v0.2.0`; provide type aliases where possible; write a `MIGRATION.md`. |
| Phase 3 (package split) is large and could destabilize | Do it last, after Phases 1 & 2; keep the public `logger` package's API identical via aliases; rely on the existing 191 tests as a safety net. |
| `context.Context` threading touches every public method | Land it as one PR with mechanical refactors; use `context.Background()` in tests to keep churn low. |
| Webhook retry/backoff can stall the alert worker | Bound retries; honor context; consider a dedicated alert dispatcher with its own queue. |
| Memory-leak fix (1.2) changes detection semantics under load | Test with realistic IP cardinality; document the `MaxTrackedIPs` tradeoff. |

---

## Recommended Sequencing

```
Week 1–2  ┌─ Phase 1.1 WebhookOutput          (M)
          ├─ Phase 1.2 DetectionState prune    (M)
          ├─ Phase 1.3 Flush + goroutine track (M)
          ├─ Phase 1.4 Remove init()           (S)
          ├─ Phase 1.5 Sentinel errors         (S)
          └─ Phase 1.6 No-panic Fatal          (S)
                  → tag v0.1.1 (pure correctness, no API break)

Week 3–4  ┌─ Phase 2.1 context.Context         (L)
          ├─ Phase 2.2 Buffer options          (S)
          └─ Phase 2.3 BlockOnFull             (S)
                  → tag v0.2.0 (breaking-change release + MIGRATION.md)

Week 5    ┌─ Phase 3.1 Split god-package       (L)
          └─ Phase 3.2 testutil                (S)
                  → tag v0.3.0 (internal layout)

Week 6+   ┌─ Phase 4.1 CLI tests               (M)
          ├─ Phase 4.2 Allocation reductions   (M)
          ├─ Phase 4.3 Observability           (M)
          ├─ Phase 4.4 Documentation           (M)
          └─ Phase 4.5 CI & tooling            (S)
                  → tag v1.0.0 (production-ready)
```

---

## Out of Scope (explicit non-goals for this plan)

- Switching to `zap`/`zerolog`-style zero-allocation APIs (different design philosophy).
- Adding new detection rules or attack types (product scope, not refactor scope).
- Multi-sink fan-out orchestration (fluentd/vector territory).
- Rewriting the YAML config schema (keep compatibility).
- Authenticated Mistral endpoints beyond the bearer token (e.g. mTLS).

---

## Definition of Done (for v1.0.0)

- [ ] All Phase 1–4 tasks merged.
- [ ] Coverage ≥ 90% on `pkg/...` and ≥ 80% on `cmd/...`.
- [ ] `go test -race ./...` green in CI on Linux + macOS.
- [ ] `govulncheck ./...` reports zero vulns.
- [ ] `golangci-lint run` clean.
- [ ] Benchmarks checked in and regressions guarded (`benchstat`).
- [ ] README + `MIGRATION.md` reflect the final API.
- [ ] Runnable examples in `example_test.go`.
- [ ] Re-run the quality audit; every dimension scores ≥ 4/5.
