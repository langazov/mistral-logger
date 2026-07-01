// example demonstrates all mistral-logger features: every log level,
// structured fields, request-scoped derived loggers, and attack detection.
// Run with: go run ./cmd/example  (or: make example)
package main

import (
	"time"

	"github.com/langazov/mistral-logger/pkg/logger"
)

func main() {
	config := &logger.Config{
		ServiceName: "demo-service",
		LogLevel:    "debug",
		Output: logger.OutputConfig{
			Console: logger.ConsoleOutputConfig{
				Enabled: true,
				Format:  "text",
			},
		},
		Detection: logger.DetectionConfig{
			Enabled: true,
		},
		Buffer: logger.BufferConfig{
			Size:    1000,
			Workers: 2,
		},
	}
	config.SetDefaults()

	log, err := logger.New(config)
	if err != nil {
		panic(err)
	}
	log.Start()
	defer log.Stop()

	// ── 1. Basic log levels ─────────────────────────────────────────────
	log.Debug("Cache warmed successfully", logger.Field{Key: "entries", Value: 15000})
	log.Info("Server listening on port 8080")
	log.Warn("Slow query detected", logger.Field{Key: "duration_ms", Value: 3400})
	log.Error("Failed to connect to upstream", logger.Field{Key: "host", Value: "db-1.internal"})
	log.Flush()

	// ── 2. Structured fields ────────────────────────────────────────────
	log.Info("User action",
		logger.Field{Key: "action", Value: "file_upload"},
		logger.Field{Key: "file_size", Value: 2048576},
		logger.Field{Key: "mime_type", Value: "application/pdf"},
	)
	log.Flush()

	// ── 3. Request-scoped derived loggers ───────────────────────────────
	reqLog := log.WithRequestID("req-9f2a1b").
		WithUserID("user-alice").
		WithIPAddress("203.0.113.42").
		WithSource("auth-handler")

	reqLog.Info("Processing login attempt")
	reqLog.Info("Credentials validated")
	reqLog.Warn("Rate limit nearly exceeded", logger.Field{Key: "attempts", Value: 8})
	reqLog.Info("Login successful")
	log.Flush()

	// ── 4. Nested derived loggers (fields don't leak to parent) ──────────
	parentLog := log.WithField("scope", "batch-job-42")
	childLog := parentLog.WithField("task", "index-rebuild")

	parentLog.Info("Batch job started")
	childLog.Debug("Rebuilding index shard 1/10")
	childLog.Info("Rebuilding index shard 5/10", logger.Field{Key: "progress", Value: "50%"})
	parentLog.Info("Batch job completed", logger.Field{Key: "duration_s", Value: 12})
	log.Flush()

	// ── 5. Attack detection (buffer routes through the detector) ────────
	time.Sleep(100 * time.Millisecond) // let the info messages flush

	log.Warn("Suspicious input received", logger.Field{Key: "input", Value: "' OR 1=1; DROP TABLE users;--"})
	log.Error("XSS attempt in form field",
		logger.Field{Key: "html", Value: "<script>alert(document.cookie)</script>"},
	)
	log.Info("Path traversal probe",
		logger.Field{Key: "path", Value: "../../etc/passwd"},
	)
	log.Flush()

	// ── 6. Multi-field entry with all context ───────────────────────────
	entry := logger.NewLogEntry(logger.LevelInfo, "Payment processed")
	entry.Source = "payment-service"
	entry.RequestID = "req-pay-001"
	entry.SessionID = "sess-abc"
	entry.UserID = "user-bob"
	entry.IPAddress = "198.51.100.7"
	entry.Fields["amount"] = 99.99
	entry.Fields["currency"] = "USD"
	entry.Fields["method"] = "credit_card"
	log.GetBuffer().Log(entry)
	log.Flush()

	time.Sleep(200 * time.Millisecond)
}
