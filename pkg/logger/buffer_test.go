package logger

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- mocks ---

// fakeOutput is a minimal OutputHandler for buffer tests. It records every
// entry/alert it receives and optionally returns an error to exercise the
// error path. It also satisfies the Output interface (SetLevel/GetLevel) so it
// can be used with OutputManager tests.
type fakeOutput struct {
	mu        sync.Mutex
	entries   []LogEntry
	alerts    []Alert
	writeErr  error
	alertErr  error
	minLevel  Level
}

func (f *fakeOutput) Write(entry LogEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	if entry.Level < f.minLevel {
		return nil
	}
	f.entries = append(f.entries, entry)
	return nil
}

func (f *fakeOutput) WriteAlert(alert Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.alertErr != nil {
		return f.alertErr
	}
	f.alerts = append(f.alerts, alert)
	return nil
}

func (f *fakeOutput) Close() error { return nil }

func (f *fakeOutput) SetLevel(level Level) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.minLevel = level
}

func (f *fakeOutput) GetLevel() Level {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.minLevel
}

// fakeDetector returns a fixed slice of alerts for each entry, so we can
// verify the buffer routes detector output to the alert worker.
type fakeDetector struct {
	alerts []Alert
}

func (fd *fakeDetector) Detect(entry LogEntry) []Alert { return fd.alerts }

// --- tests ---

func TestBufferMetricsAll(t *testing.T) {
	m := NewBufferMetrics()
	m.IncrementLogsProcessed()
	m.IncrementLogsProcessed()
	m.IncrementLogsDropped()
	m.IncrementAlertsGenerated()
	m.IncrementAlertsDropped()
	m.IncrementErrors()

	got := m.GetMetrics()
	assert.Equal(t, int64(2), got.LogsProcessed)
	assert.Equal(t, int64(1), got.LogsDropped)
	assert.Equal(t, int64(1), got.AlertsGenerated)
	assert.Equal(t, int64(1), got.AlertsDropped)
	assert.Equal(t, int64(1), got.Errors)
}

func TestBufferLogAndProcess(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(10, 2, out, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	require.NoError(t, buf.Log(NewLogEntry(LevelInfo, "hello")))
	require.NoError(t, buf.Log(NewLogEntry(LevelError, "world")))

	require.Eventually(t, func() bool {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.entries) == 2
	}, time.Second, 5*time.Millisecond, "both entries should be written")

	out.mu.Lock()
	assert.Len(t, out.entries, 2)
	out.mu.Unlock()

	m := buf.GetMetrics()
	assert.Equal(t, int64(2), m.LogsProcessed)
	assert.Equal(t, int64(0), m.LogsDropped)
}

func TestBufferLogDroppedWhenFull(t *testing.T) {
	out := &fakeOutput{}
	// Small buffer, no workers started — fills immediately.
	buf := NewBuffer(1, 1, out, nil, 1, time.Second)

	// First one goes into the channel buffer (capacity 1) without a worker.
	require.NoError(t, buf.Log(NewLogEntry(LevelInfo, "first")))
	// Second one cannot be enqueued (channel full, no worker draining) and
	// must be dropped with a descriptive error.
	err := buf.Log(NewLogEntry(LevelInfo, "second"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dropped")

	m := buf.GetMetrics()
	assert.Equal(t, int64(1), m.LogsDropped)
}

func TestBufferLogAfterStopReturnsError(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(1, 1, out, nil, 1, time.Second)
	buf.Start()
	buf.Stop()

	err := buf.Log(NewLogEntry(LevelInfo, "x"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stopped")
}

func TestBufferLogSync(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(2, 1, out, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	require.NoError(t, buf.LogSync(NewLogEntry(LevelInfo, "sync-entry")))
	require.Eventually(t, func() bool {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.entries) == 1
	}, time.Second, 5*time.Millisecond)
}

func TestBufferLogSyncAfterStop(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(1, 1, out, nil, 1, time.Second)
	buf.Start()
	buf.Stop()
	err := buf.LogSync(NewLogEntry(LevelInfo, "x"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stopped")
}

func TestBufferAlertHappyPath(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(4, 1, out, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	buf.Alert(NewAlert("a1", "type", SeverityHigh, "msg", LogEntry{}))
	require.Eventually(t, func() bool {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.alerts) == 1
	}, time.Second, 5*time.Millisecond)

	m := buf.GetMetrics()
	assert.Equal(t, int64(1), m.AlertsGenerated)
}

func TestBufferAlertDroppedWhenFull(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(1, 1, out, nil, 1, time.Second)
	// Don't start the alert worker; fill the channel.
	buf.Alert(NewAlert("a1", "t", SeverityLow, "m", LogEntry{}))
	buf.Alert(NewAlert("a2", "t", SeverityLow, "m", LogEntry{})) // dropped

	m := buf.GetMetrics()
	assert.Equal(t, int64(1), m.AlertsDropped)
}

func TestBufferRoutesDetectorAlerts(t *testing.T) {
	out := &fakeOutput{}
	fd := &fakeDetector{alerts: []Alert{
		NewAlert("det-1", "sql_injection", SeverityCritical, "injection", LogEntry{}),
	}}
	buf := NewBuffer(4, 1, out, fd, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	require.NoError(t, buf.Log(NewLogEntry(LevelWarn, "suspicious")))

	require.Eventually(t, func() bool {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.alerts) == 1 && len(out.entries) == 1
	}, time.Second, 5*time.Millisecond)

	out.mu.Lock()
	assert.Equal(t, "det-1", out.alerts[0].ID)
	out.mu.Unlock()
}

func TestBufferSurfacesWriteError(t *testing.T) {
	out := &fakeOutput{writeErr: errors.New("disk full")}
	buf := NewBuffer(4, 1, out, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	require.NoError(t, buf.Log(NewLogEntry(LevelInfo, "x")))
	require.Eventually(t, func() bool {
		return buf.GetMetrics().Errors > 0
	}, time.Second, 5*time.Millisecond, "write error should be counted")
}

func TestBufferSurfacesAlertWriteError(t *testing.T) {
	out := &fakeOutput{alertErr: errors.New("alert sink down")}
	buf := NewBuffer(4, 1, out, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	buf.Alert(NewAlert("a1", "t", SeverityLow, "m", LogEntry{}))
	require.Eventually(t, func() bool {
		return buf.GetMetrics().Errors > 0
	}, time.Second, 5*time.Millisecond)
}

func TestBufferSizeReflectsPending(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(10, 1, out, nil, 1, time.Second)
	// Don't start workers; entries remain buffered.
	_ = buf.Log(NewLogEntry(LevelInfo, "1"))
	_ = buf.Log(NewLogEntry(LevelInfo, "2"))
	assert.Equal(t, 2, buf.Size())
}

func TestBufferFlushEmptiesBuffer(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(10, 2, out, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	for i := 0; i < 5; i++ {
		_ = buf.Log(NewLogEntry(LevelInfo, "entry"))
	}

	// Flush should drain within its timeout.
	buf.Flush()
	// Workers may still be finishing; allow a tiny grace then verify.
	require.Eventually(t, func() bool {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.entries) == 5
	}, 2*time.Second, 5*time.Millisecond)
}

func TestBufferStopIsIdempotent(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(2, 1, out, nil, 1, time.Second)
	buf.Start()
	buf.Stop()
	assert.NotPanics(t, func() { buf.Stop() })
}

func TestBufferNewBufferClampsZeroWorkers(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(2, 0, out, nil, 1, time.Second)
	assert.Equal(t, 1, buf.workers, "zero workers should be clamped to 1")
}

func TestTruncateForLog(t *testing.T) {
	short := "abc"
	assert.Equal(t, short, truncateForLog(short, 10))
	long := string(make([]byte, 100))
	assert.Equal(t, 80+len("..."), len(truncateForLog(long, 80)))
	assert.Contains(t, truncateForLog(long, 80), "...")
}

func TestBufferBlockOnFull(t *testing.T) {
	out := &fakeOutput{}
	buf := NewBuffer(1, 1, out, nil, 1, time.Second)
	buf.SetBlockOnFull(true)
	// Don't start workers — fill the 1-capacity channel.
	require.NoError(t, buf.Log(NewLogEntry(LevelInfo, "first")))

	// Second Log should block (channel full, no worker draining).
	done := make(chan error, 1)
	go func() { done <- buf.Log(NewLogEntry(LevelInfo, "second")) }()

	select {
	case <-done:
		t.Fatal("BlockOnFull should block when buffer is full")
	case <-time.After(50 * time.Millisecond):
	}

	// Start the worker; now the blocked entry should drain.
	buf.wg.Add(1)
	go buf.worker()
	buf.wg.Add(1)
	go buf.alertWorker()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("blocked entry should complete once a worker starts")
	}

	buf.Stop()
}

func TestBufferFlushWaitsForInProgressWrite(t *testing.T) {
	// Inject a slow Write (50ms) to prove Flush waits for the write, not
	// just the channel drain.
	slowOut := &fakeOutput{}
	buf := NewBuffer(4, 1, slowOut, nil, 1, time.Second)
	buf.Start()
	defer buf.Stop()

	// Replace the output with a slow one.
	buf.output = &slowOutput{delay: 50 * time.Millisecond}

	buf.Log(NewLogEntry(LevelInfo, "slow"))
	buf.Flush()

	// If Flush didn't wait for inFlight, this would be 1 (still writing).
	assert.Equal(t, int64(0), buf.InFlight())
	slowOut.mu.Lock()
	assert.Len(t, slowOut.entries, 0) // went to slowOutput, not fakeOutput
	slowOut.mu.Unlock()
}

// slowOutput wraps fakeOutput with a configurable delay.
type slowOutput struct {
	fakeOutput
	delay time.Duration
}

func (s *slowOutput) Write(entry LogEntry) error {
	time.Sleep(s.delay)
	return nil
}
