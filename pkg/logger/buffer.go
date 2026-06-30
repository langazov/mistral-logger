package logger

import (
	"fmt"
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
	batchSize  int
	batchTimeout time.Duration
	metrics    *BufferMetrics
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
		Errors:          m.Errors,
	}
}

// NewBuffer creates a new buffer with the specified size and number of workers
func NewBuffer(size int, workers int, output OutputHandler, detector DetectorHandler, batchSize int, batchTimeout time.Duration) *Buffer {
	return &Buffer{
		entries:     make(chan LogEntry, size),
		alerts:      make(chan Alert, size),
		stopChan:    make(chan struct{}),
		output:      output,
		detector:    detector,
		batchSize:   batchSize,
		batchTimeout: batchTimeout,
		metrics:     NewBufferMetrics(),
	}
}

// Start starts the buffer workers
func (b *Buffer) Start() {
	for i := 0; i < b.batchSize; i++ {
		b.wg.Add(1)
		go b.worker()
	}
	
	// Start alert handler
	b.wg.Add(1)
	go b.alertWorker()
}

// Stop stops the buffer and waits for all workers to finish
func (b *Buffer) Stop() {
	close(b.stopChan)
	b.wg.Wait()
}

// Log sends a log entry to the buffer
func (b *Buffer) Log(entry LogEntry) error {
	select {
	case b.entries <- entry:
		b.metrics.IncrementLogsProcessed()
		return nil
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return nil
	default:
		// Buffer is full, drop the log
		b.metrics.IncrementLogsDropped()
		return nil
	}
}

// LogSync sends a log entry synchronously (blocks if buffer is full)
func (b *Buffer) LogSync(entry LogEntry) error {
	select {
	case b.entries <- entry:
		b.metrics.IncrementLogsProcessed()
		return nil
	case <-b.stopChan:
		b.metrics.IncrementLogsDropped()
		return fmt.Errorf("buffer stopped")
	}
}

// Alert sends an alert to the alert channel
func (b *Buffer) Alert(alert Alert) {
	select {
	case b.alerts <- alert:
		b.metrics.IncrementAlertsGenerated()
	default:
		// Alert channel is full, drop the alert
		b.metrics.IncrementLogsDropped()
	}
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
			
			// Write the log entry
			if err := b.output.Write(entry); err != nil {
				b.metrics.IncrementErrors()
				// Log the error to stderr
				// In production, you might want to handle this differently
			}
			
			// Send alerts
			for _, alert := range alerts {
				b.alerts <- alert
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
			
			// Write the alert
			if err := b.output.WriteAlert(alert); err != nil {
				b.metrics.IncrementErrors()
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
