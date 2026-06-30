package logger

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Buffer provides asynchronous log processing with worker pool
type Buffer struct {
	entries    chan LogEntry
	alerts     chan Alert
	stopChan   chan struct{}
	wg         sync.WaitGroup
	output     OutputHandler
	detector   DetectorHandler
	workers    int
	batchSize  int
	batchTimeout time.Duration
	metrics    *BufferMetrics
	stopOnce   sync.Once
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
		entries:     make(chan LogEntry, size),
		alerts:      make(chan Alert, size),
		stopChan:    make(chan struct{}),
		output:      output,
		detector:    detector,
		workers:     workers,
		batchSize:   batchSize,
		batchTimeout: batchTimeout,
		metrics:     NewBufferMetrics(),
	}
}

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
	// Fast-path: refuse immediately if we're already stopped. Without this,
	// a closed stopChan and a channel-with-capacity would race in select and
	// sometimes strand entries in the (now-undrained) channel.
	select {
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return fmt.Errorf("buffer stopped; log entry dropped")
	default:
	}
	select {
	case b.entries <- entry:
		b.metrics.IncrementLogsProcessed()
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

// Flush waits for all entries in the buffer to be processed
func (b *Buffer) Flush() {
	// Wait for buffer to empty with timeout
	timeout := time.After(5 * time.Second)
	for {
		select {
		case <-timeout:
			return
		default:
			if len(b.entries) == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
