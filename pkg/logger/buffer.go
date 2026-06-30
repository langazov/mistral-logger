package logger

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Buffer provides asynchronous log processing with worker pool
type Buffer struct {
	entries      chan LogEntry
	alerts       chan Alert
	stopChan     chan struct{}
	wg           sync.WaitGroup
	output       OutputHandler
	detector     DetectorHandler
	workers      int
	batchSize    int
	batchTimeout time.Duration
	metrics      *BufferMetrics
	stopOnce     sync.Once
	// inFlight tracks entries that have been accepted but not yet written.
	// Flush waits for this to reach 0.
	inFlight    atomic.Int64
	blockOnFull bool
}

// OutputHandler is the interface for handling log output
type OutputHandler interface {
	Write(entry LogEntry) error
	WriteAlert(alert Alert) error
	Close() error
}

// DetectorHandler is the interface for detecting attacks
type DetectorHandler interface {
	Detect(entry LogEntry) []Alert
}

// BufferMetrics holds buffer metrics
type BufferMetrics struct {
	LogsProcessed   int64
	LogsDropped     int64
	AlertsGenerated int64
	AlertsDropped   int64
	Errors          int64
	mu              sync.Mutex
}

// NewBufferMetrics creates a new BufferMetrics instance
func NewBufferMetrics() *BufferMetrics {
	return &BufferMetrics{}
}

// IncrementLogsProcessed increments the logs processed counter
func (m *BufferMetrics) IncrementLogsProcessed() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.LogsProcessed++
}

// IncrementLogsDropped increments the logs dropped counter
func (m *BufferMetrics) IncrementLogsDropped() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.LogsDropped++
}

// IncrementAlertsGenerated increments the alerts generated counter
func (m *BufferMetrics) IncrementAlertsGenerated() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.AlertsGenerated++
}

// IncrementAlertsDropped increments the alerts dropped counter
func (m *BufferMetrics) IncrementAlertsDropped() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.AlertsDropped++
}

// IncrementErrors increments the errors counter
func (m *BufferMetrics) IncrementErrors() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Errors++
}

// GetMetrics returns a copy of the current metrics
func (m *BufferMetrics) GetMetrics() BufferMetrics {
	m.mu.Lock()
	defer m.mu.Unlock()
	return BufferMetrics{
		LogsProcessed:   m.LogsProcessed,
		LogsDropped:     m.LogsDropped,
		AlertsGenerated: m.AlertsGenerated,
		AlertsDropped:   m.AlertsDropped,
		Errors:          m.Errors,
	}
}

// NewBuffer creates a new buffer with the specified size and number of workers
func NewBuffer(size int, workers int, output OutputHandler, detector DetectorHandler, batchSize int, batchTimeout time.Duration) *Buffer {
	if workers <= 0 {
		workers = 1
	}
	return &Buffer{
		entries:      make(chan LogEntry, size),
		alerts:       make(chan Alert, size),
		stopChan:     make(chan struct{}),
		output:       output,
		detector:     detector,
		workers:      workers,
		batchSize:    batchSize,
		batchTimeout: batchTimeout,
		metrics:      NewBufferMetrics(),
	}
}

// BufferOption configures a Buffer constructed via NewBufferWithOptions.
type BufferOption func(*Buffer)

// WithSize sets the entry-channel capacity.
func WithSize(n int) BufferOption { return func(b *Buffer) { b.entries = make(chan LogEntry, n) } }

// WithWorkers sets the number of worker goroutines.
func WithWorkers(n int) BufferOption { return func(b *Buffer) { if n > 0 { b.workers = n } } }

// WithBatchSize sets the batch size for bulk processing.
func WithBatchSize(n int) BufferOption { return func(b *Buffer) { b.batchSize = n } }

// WithFlushInterval sets the flush interval.
func WithFlushInterval(d time.Duration) BufferOption { return func(b *Buffer) { b.batchTimeout = d } }

// WithBlockOnFull enables backpressure (block instead of drop when full).
func WithBlockOnFull() BufferOption { return func(b *Buffer) { b.blockOnFull = true } }

// NewBufferWithOptions creates a Buffer from required dependencies plus options.
func NewBufferWithOptions(output OutputHandler, detector DetectorHandler, opts ...BufferOption) *Buffer {
	b := &Buffer{
		entries:      make(chan LogEntry, 10000), // default
		alerts:       make(chan Alert, 10000),
		stopChan:     make(chan struct{}),
		output:       output,
		detector:     detector,
		workers:      10,
		batchSize:    100,
		batchTimeout: 5 * time.Second,
		metrics:      NewBufferMetrics(),
	}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// SetBlockOnFull configures the buffer to block (instead of dropping) when the
// channel is full. This provides backpressure at the cost of latency.
func (b *Buffer) SetBlockOnFull(v bool) { b.blockOnFull = v }

// Start starts the buffer workers. It spawns exactly b.workers goroutines
// (plus one alert worker). Previously it spawned b.batchSize goroutines,
// which defaulted to ~1000 — an unintentional goroutine storm that amplified
// regex/API cost under load.
func (b *Buffer) Start() {
	for i := 0; i < b.workers; i++ {
		b.wg.Add(1)
		go b.worker()
	}

	// Start alert handler
	b.wg.Add(1)
	go b.alertWorker()
}

// Stop stops the buffer and waits for all workers to finish. It is idempotent;
// calling it more than once is a no-op (the underlying channel close is
// guarded by sync.Once so it does not panic on repeated calls).
func (b *Buffer) Stop() {
	b.stopOnce.Do(func() {
		close(b.stopChan)
	})
	b.wg.Wait()
}

// Log sends a log entry to the buffer. If the buffer is full the entry is
// dropped (counted in metrics), a warning is written to stderr, and an error
// is returned so the caller can tell that the entry was not processed. For a
// security logger, silently dropping entries (and returning nil) is
// dangerous: an operator can miss an ongoing attack.
func (b *Buffer) Log(entry LogEntry) error {
	// Fast-path: refuse immediately if we're already stopped.
	select {
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return fmt.Errorf("buffer stopped; log entry dropped")
	default:
	}

	if b.blockOnFull {
		// Blocking mode: provide backpressure.
		select {
		case b.entries <- entry:
			b.metrics.IncrementLogsProcessed()
			b.inFlight.Add(1)
			return nil
		case <-b.stopChan:
			b.metrics.IncrementLogsDropped()
			return fmt.Errorf("buffer stopped; log entry dropped")
		}
	}

	select {
	case b.entries <- entry:
		b.metrics.IncrementLogsProcessed()
		b.inFlight.Add(1)
		return nil
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return fmt.Errorf("buffer stopped; log entry dropped")
	default:
		b.metrics.IncrementLogsDropped()
		fmt.Fprintf(os.Stderr, "warning: log buffer full; dropping entry (level=%s message=%q)\n", entry.Level.String(), truncateForLog(entry.Message, 80))
		return fmt.Errorf("buffer full; log entry dropped")
	}
}

// LogSync sends a log entry synchronously (blocks if buffer is full). Returns
// an error deterministically if the buffer has been stopped.
func (b *Buffer) LogSync(entry LogEntry) error {
	select {
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return fmt.Errorf("buffer stopped")
	default:
	}
	select {
	case b.entries <- entry:
		b.metrics.IncrementLogsProcessed()
		b.inFlight.Add(1)
		return nil
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return fmt.Errorf("buffer stopped")
	}
}

// Alert sends an alert to the alert channel. If the channel is full the alert
// is dropped and counted in AlertsDropped (separately from LogsDropped), and a
// warning is written to stderr so a security operator can see the miss.
func (b *Buffer) Alert(alert Alert) {
	select {
	case b.alerts <- alert:
		b.metrics.IncrementAlertsGenerated()
	default:
		b.metrics.IncrementAlertsDropped()
		fmt.Fprintf(os.Stderr, "warning: alert buffer full; dropping alert %s (%s, severity=%s)\n", alert.ID, alert.Type, alert.Severity)
	}
}

// truncateForLog bounds the length of a string emitted to stderr.
func truncateForLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// worker processes log entries from the buffer
func (b *Buffer) worker() {
	defer b.wg.Done()

	for {
		select {
		case entry, ok := <-b.entries:
			if !ok {
				return
			}

			// Detect attacks
			var alerts []Alert
			if b.detector != nil {
				alerts = b.detector.Detect(entry)
			}

			// Write the log entry. Surface failures (to stderr + metrics)
			// rather than swallowing them — for a security logger, silent
			// output failure means a degraded audit trail no one notices.
			if err := b.output.Write(entry); err != nil {
				b.metrics.IncrementErrors()
				fmt.Fprintf(os.Stderr, "error: failed to write log entry: %v\n", err)
			}
			// Decrement inFlight AFTER the write completes so Flush can
			// guarantee all accepted entries have been handed to output.
			b.inFlight.Add(-1)

			// Send alerts (non-blocking; dropped alerts are reported by Alert).
			for _, alert := range alerts {
				b.Alert(alert)
			}

		case <-b.stopChan:
			return
		}
	}
}

// alertWorker processes alerts from the alert channel
func (b *Buffer) alertWorker() {
	defer b.wg.Done()

	for {
		select {
		case alert, ok := <-b.alerts:
			if !ok {
				return
			}

			if err := b.output.WriteAlert(alert); err != nil {
				b.metrics.IncrementErrors()
				fmt.Fprintf(os.Stderr, "error: failed to write alert %s: %v\n", alert.ID, err)
			}

		case <-b.stopChan:
			return
		}
	}
}

// GetMetrics returns the current buffer metrics
func (b *Buffer) GetMetrics() BufferMetrics {
	return b.metrics.GetMetrics()
}

// Size returns the current number of entries in the buffer
func (b *Buffer) Size() int {
	return len(b.entries)
}

// FlushCtx waits for all entries to be processed AND in-progress writes to
// complete, or until ctx is cancelled.
func (b *Buffer) FlushCtx(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if len(b.entries) == 0 && b.inFlight.Load() == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// Flush is a convenience wrapper that uses a 10s timeout context.
func (b *Buffer) Flush() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b.FlushCtx(ctx)
}

// InFlight returns the number of entries that have been accepted but not yet
// handed to the output handler's Write method.
func (b *Buffer) InFlight() int64 { return b.inFlight.Load() }
