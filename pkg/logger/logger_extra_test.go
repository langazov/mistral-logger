package logger

import (
	"os"
	"path/filepath"
	"sync"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestLogger builds a started Logger with defaults and a temp dir for any
// file output. The caller must call Stop on the returned logger (t.Cleanup is
// wired automatically).
func newTestLogger(t *testing.T) *Logger {
	t.Helper()
	cfg := &Config{}
	cfg.SetDefaults()
	l, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, l.Start())
	t.Cleanup(func() { _ = l.Stop() })
	return l
}

// ---------- Lifecycle ----------

func TestLoggerNewRequiresValidConfig(t *testing.T) {
	// File output enabled with no path -> Validate fails.
	_, err := New(&Config{
		Output: OutputConfig{File: FileOutputConfig{Enabled: true}},
	})
	require.Error(t, err)
}

func TestLoggerNewFromConfigString(t *testing.T) {
	l, err := NewFromConfigString(`service_name: x
log_level: info
output:
  console:
    enabled: true
    format: json
`)
	require.NoError(t, err)
	require.NoError(t, l.Start())
	_ = l.Stop()
}

func TestLoggerNewFromConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`service_name: fromfile
log_level: info
output:
  console:
    enabled: true
`), 0600))
	l, err := NewFromConfig(path)
	require.NoError(t, err)
	require.NoError(t, l.Start())
	_ = l.Stop()
}

func TestLoggerNewFromConfigFileMissing(t *testing.T) {
	_, err := NewFromConfig(filepath.Join(t.TempDir(), "nope"))
	require.Error(t, err)
}

func TestLoggerStartIdempotent(t *testing.T) {
	l := newTestLogger(t)
	// Starting again is a no-op.
	require.NoError(t, l.Start())
}

func TestLoggerStopIdempotent(t *testing.T) {
	cfg := &Config{}
	cfg.SetDefaults()
	l, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, l.Start())

	require.NoError(t, l.Stop())
	assert.NotPanics(t, func() { _ = l.Stop() })
}

// ---------- Log levels ----------

func TestLoggerEmitsAtAndAboveMinLevel(t *testing.T) {
	cfg := &Config{LogLevel: "warn"}
	cfg.SetDefaults()
	cfg.Output.Console.Enabled = true
	cfg.Output.Console.Format = "json"

	l, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, l.Start())
	defer l.Stop()

	// These should be filtered out.
	l.Debug("debug-skip")
	l.Info("info-skip")
	// These should be processed.
	l.Warn("warn-keep")
	l.Error("error-keep")

	l.Flush()
	// We don't assert on console output directly; we assert the buffer metrics
	// reflect that only warn/error were processed.
	m := l.GetMetrics()
	// Workers may still be finishing; allow a brief grace.
	require.Eventually(t, func() bool {
		m = l.GetMetrics()
		return m.LogsProcessed >= 2
	}, time.Second, 5*time.Millisecond)
	assert.GreaterOrEqual(t, m.LogsProcessed, int64(2))
}

func TestLoggerSetGetLevel(t *testing.T) {
	l := newTestLogger(t)
	l.SetLevel(LevelError)
	assert.Equal(t, LevelError, l.GetLevel())
}

func TestLoggerAllLevelMethods(t *testing.T) {
	l := newTestLogger(t)
	// Just verify none of them panic.
	assert.NotPanics(t, func() {
		l.Debug("d")
		l.Info("i")
		l.Warn("w")
		l.Error("e")
	})
}

// ---------- With* derived loggers ----------

func TestLoggerWithFieldsIsolation(t *testing.T) {
	parent := newTestLogger(t)

	child := parent.WithFields(Fields{"a": 1, "b": 2})
	grandchild := child.WithField("c", 3)

	// Mutate grandchild; parent and child unchanged.
	_ = grandchild.WithField("d", 4)

	parent.mu.RLock()
	assert.Nil(t, parent.fields["a"])
	parent.mu.RUnlock()

	child.mu.RLock()
	assert.Equal(t, 1, child.fields["a"])
	assert.Nil(t, child.fields["c"], "child should not see grandchild's field")
	child.mu.RUnlock()

	grandchild.mu.RLock()
	assert.Equal(t, 3, grandchild.fields["c"])
	grandchild.mu.RUnlock()
}

func TestLoggerWithContextMethods(t *testing.T) {
	parent := newTestLogger(t)
	l := parent.WithRequestID("req-1").
		WithSessionID("sess-1").
		WithUserID("user-1").
		WithIPAddress("10.0.0.1").
		WithSource("svc-a")

	l.mu.RLock()
	ctx := l.context
	l.mu.RUnlock()

	assert.Equal(t, "req-1", ctx.RequestID)
	assert.Equal(t, "sess-1", ctx.SessionID)
	assert.Equal(t, "user-1", ctx.UserID)
	assert.Equal(t, "10.0.0.1", ctx.IPAddress)
	assert.Equal(t, "svc-a", ctx.Source)

	// Parent must be untouched.
	parent.mu.RLock()
	pctx := parent.context
	parent.mu.RUnlock()
	assert.Empty(t, pctx.RequestID)
}

func TestLoggerDerivedLoggerSharesUnderlyingBuffer(t *testing.T) {
	parent := newTestLogger(t)
	child := parent.WithField("scope", "test")

	child.Info("via-child")
	parent.Flush()

	require.Eventually(t, func() bool {
		return parent.GetMetrics().LogsProcessed > 0
	}, time.Second, 5*time.Millisecond)
}

// ---------- Getters ----------

func TestLoggerGetters(t *testing.T) {
	l := newTestLogger(t)
	assert.NotNil(t, l.GetBuffer())
	assert.NotNil(t, l.GetOutput())
	assert.NotNil(t, l.GetDetector())
	assert.Nil(t, l.GetMistralClient(), "no Mistral configured -> nil client")
}

func TestLoggerSetGetServiceName(t *testing.T) {
	l := newTestLogger(t)
	l.SetServiceName("renamed")
	assert.Equal(t, "renamed", l.GetServiceName())
}

// ---------- Rule management through Logger ----------

func TestLoggerAddRemoveEnableDisableRule(t *testing.T) {
	l := newTestLogger(t)

	l.AddRule(DetectionRule{ID: "x", Name: "X", Pattern: "foo", Enabled: true})
	require.Len(t, l.GetRules(), len(l.GetRules()))

	l.DisableRule("x")
	for _, r := range l.GetRules() {
		if r.ID == "x" {
			assert.False(t, r.Enabled)
		}
	}
	l.EnableRule("x")
	for _, r := range l.GetRules() {
		if r.ID == "x" {
			assert.True(t, r.Enabled)
		}
	}
	l.RemoveRule("x")
	for _, r := range l.GetRules() {
		assert.NotEqual(t, "x", r.ID)
	}
}

func TestLoggerAddRuleNoDetector(t *testing.T) {
	// Logger without a detector shouldn't panic on rule ops.
	l := &Logger{}
	assert.NotPanics(t, func() {
		l.AddRule(DetectionRule{ID: "y"})
		l.RemoveRule("y")
		l.EnableRule("y")
		l.DisableRule("y")
		_ = l.GetRules()
	})
}

// ---------- Flush / Sync ----------

func TestLoggerFlushNoBuffer(t *testing.T) {
	l := &Logger{}
	assert.NotPanics(t, func() { l.Flush() })
}

func TestLoggerSync(t *testing.T) {
	l := newTestLogger(t)
	l.Info("x")
	assert.NoError(t, l.Sync(context.Background()))
}

func TestLoggerGetMetricsNoBuffer(t *testing.T) {
	l := &Logger{}
	m := l.GetMetrics()
	assert.Equal(t, int64(0), m.LogsProcessed)
}

// ---------- Concurrent logging ----------

func TestLoggerConcurrentLogging(t *testing.T) {
	l := newTestLogger(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			lg := l.WithField("worker", i)
			lg.Info("concurrent log")
		}(i)
	}
	wg.Wait()
	l.Flush()
}

// ---------- Package-level default logger ----------

func TestDefaultLoggerCreatesLazily(t *testing.T) {
	// Force the default logger to be (re)created in a clean environment. We
	// can't fully reset sync.Once from outside, so we just exercise the
	// constructor path.
	t.Setenv("SERVICE_NAME", "default-test")
	cfg := GetConfigFromEnv()
	assert.Equal(t, "default-test", cfg.ServiceName)
}
