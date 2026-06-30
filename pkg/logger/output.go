package logger

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Output is the interface for log output handlers
type Output interface {
	Write(entry LogEntry) error
	WriteAlert(alert Alert) error
	Close() error
	SetLevel(level Level)
	GetLevel() Level
}

// AlertOutput is the interface for alert output handlers
type AlertOutput interface {
	WriteAlert(alert Alert) error
	Close() error
}

// OutputManager manages multiple log outputs
type OutputManager struct {
	outputs     []Output
	alertOutputs []AlertOutput
	mu          sync.RWMutex
	minLevel    Level
}

// NewOutputManager creates a new output manager
func NewOutputManager() *OutputManager {
	return &OutputManager{
		outputs:     make([]Output, 0),
		alertOutputs: make([]AlertOutput, 0),
		minLevel:    LevelDebug,
	}
}

// AddOutput adds a new output handler
func (m *OutputManager) AddOutput(output Output) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outputs = append(m.outputs, output)
}

// AddAlertOutput adds a new alert output handler
func (m *OutputManager) AddAlertOutput(output AlertOutput) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.alertOutputs = append(m.alertOutputs, output)
}

// Write writes a log entry to all outputs
func (m *OutputManager) Write(entry LogEntry) error {
	if entry.Level < m.minLevel {
		return nil
	}
	
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	var firstErr error
	for _, output := range m.outputs {
		if err := output.Write(entry); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	
	return firstErr
}

// WriteAlert writes an alert to all alert outputs
func (m *OutputManager) WriteAlert(alert Alert) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	var firstErr error
	for _, output := range m.alertOutputs {
		if err := output.WriteAlert(alert); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	
	// Also write to regular outputs
	for _, output := range m.outputs {
		if err := output.WriteAlert(alert); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	
	return firstErr
}

// Close closes all outputs
func (m *OutputManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	var firstErr error
	for _, output := range m.outputs {
		if err := output.Close(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	
	for _, output := range m.alertOutputs {
		if err := output.Close(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	
	return firstErr
}

// SetLevel sets the minimum log level for all outputs
func (m *OutputManager) SetLevel(level Level) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.minLevel = level
	for _, output := range m.outputs {
		output.SetLevel(level)
	}
}

// GetLevel returns the current minimum log level
func (m *OutputManager) GetLevel() Level {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.minLevel
}

// OutputCount returns the number of outputs
func (m *OutputManager) OutputCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.outputs)
}

// ConsoleOutput writes log entries to the console (stdout or stderr)
type ConsoleOutput struct {
	format   string
	output   *os.File
	mu       sync.Mutex
	minLevel Level
	useColor bool
}

// SetColor explicitly enables or disables ANSI color output, overriding the
// auto-detected TTY check.
func (c *ConsoleOutput) SetColor(enabled bool) { c.useColor = enabled }

// NewConsoleOutput creates a new console output handler. ANSI colors are
// auto-enabled when the output is a terminal (TTY) and auto-disabled when
// piped to a file.
func NewConsoleOutput(format string, outputStream string, minLevel Level) (*ConsoleOutput, error) {
	outputFile := os.Stdout

	if strings.ToLower(outputStream) == "stderr" {
		outputFile = os.Stderr
	}

	return &ConsoleOutput{
		format:   format,
		output:   outputFile,
		minLevel: minLevel,
		useColor: isTerminal(outputFile),
	}, nil
}

// isTerminal returns true if f is connected to a terminal (character device).
// This avoids raw ANSI escape codes in piped/file output.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// Write writes a log entry to the console
func (c *ConsoleOutput) Write(entry LogEntry) error {
	if entry.Level < c.minLevel {
		return nil
	}
	
	formatted, err := c.formatEntry(entry)
	if err != nil {
		return fmt.Errorf("failed to format log entry: %w", err)
	}
	
	c.mu.Lock()
	defer c.mu.Unlock()
	
	_, err = fmt.Fprintln(c.output, formatted)
	return err
}

// formatEntry formats a log entry based on the configured format
func (c *ConsoleOutput) formatEntry(entry LogEntry) (string, error) {
	if c.format == "text" {
		return c.formatText(entry)
	}
	return c.formatJSON(entry)
}

// formatJSON formats a log entry as JSON
func (c *ConsoleOutput) formatJSON(entry LogEntry) (string, error) {
	formattedEntry := struct {
		Timestamp string                 `json:"timestamp"`
		Level     string                 `json:"level"`
		Message   string                 `json:"message"`
		Source    string                 `json:"source,omitempty"`
		RequestID string                 `json:"request_id,omitempty"`
		SessionID string                 `json:"session_id,omitempty"`
		UserID    string                 `json:"user_id,omitempty"`
		IPAddress string                 `json:"ip_address,omitempty"`
		Fields    map[string]interface{} `json:"fields,omitempty"`
	}{
		Timestamp: entry.Timestamp.Format(time.RFC3339Nano),
		Level:     entry.Level.String(),
		Message:   entry.Message,
		Source:    entry.Source,
		RequestID: entry.RequestID,
		SessionID: entry.SessionID,
		UserID:    entry.UserID,
		IPAddress: entry.IPAddress,
		Fields:    entry.Fields,
	}

	data, err := json.Marshal(formattedEntry)
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// formatText formats a log entry as colored plain text. ANSI colors are only
// emitted when useColor is true (auto-detected at construction time).
func (c *ConsoleOutput) formatText(entry LogEntry) (string, error) {
	var sb strings.Builder

	// Timestamp — dim gray
	sb.WriteString(c.color(colorTimestamp, entry.Timestamp.Format("2006-01-02 15:04:05.000")))
	sb.WriteString(" ")

	// Level — severity-colored, padded to 5 chars for alignment
	levelStr := entry.Level.String()
	levelColor := getLevelColor(entry.Level)
	if c.useColor {
		sb.WriteString(levelColor + ansiBold + "[" + levelStr + "]" + resetColor)
	} else {
		sb.WriteString("[" + levelStr + "]")
	}
	sb.WriteString(" ")

	// Source — blue
	if entry.Source != "" {
		sb.WriteString(c.color(colorSource, "["+entry.Source+"]") + " ")
	}

	// Message — default (no color); bold for Error/Fatal
	if entry.Level >= LevelError {
		sb.WriteString(c.color(ansiBold, entry.Message))
	} else {
		sb.WriteString(entry.Message)
	}

	// Fields — cyan keys, white values
	if len(entry.Fields) > 0 {
		sb.WriteString(" ")
		first := true
		for k, v := range entry.Fields {
			if !first {
				sb.WriteString(" ")
			}
			first = false
			if c.useColor {
				sb.WriteString(colorFieldKey + k + "=" + colorFieldValue + fmt.Sprintf("%v", v) + resetColor)
			} else {
				sb.WriteString(fmt.Sprintf("%s=%v", k, v))
			}
		}
	}

	// Context IDs — magenta
	if entry.RequestID != "" || entry.SessionID != "" || entry.UserID != "" || entry.IPAddress != "" {
		sb.WriteString(" ")
		parts := make([]string, 0, 4)
		if entry.RequestID != "" {
			parts = append(parts, "request_id="+entry.RequestID)
		}
		if entry.SessionID != "" {
			parts = append(parts, "session_id="+entry.SessionID)
		}
		if entry.UserID != "" {
			parts = append(parts, "user_id="+entry.UserID)
		}
		if entry.IPAddress != "" {
			parts = append(parts, "ip="+entry.IPAddress)
		}
		sb.WriteString(c.color(colorContext, strings.Join(parts, " ")))
	}

	return sb.String(), nil
}

// ANSI color / style codes
const (
	resetColor = "\033[0m"
	// Styles
	ansiBold = "\033[1m"
	ansiDim  = "\033[2m"
	// Foreground colors
	colorDebug = "\033[36m" // Cyan
	colorInfo  = "\033[32m" // Green
	colorWarn  = "\033[33m" // Yellow
	colorError = "\033[31m" // Red
	colorFatal = "\033[35m" // Magenta
	// Extended colors for text-format elements
	colorTimestamp = "\033[90m" // Bright black (gray)
	colorSource    = "\033[34m" // Blue
	colorFieldKey  = "\033[36m" // Cyan
	colorFieldValue= "\033[37m" // White
	colorContext   = "\033[35m" // Magenta
	colorAlert     = "\033[1;31m" // Bold red
)

// getLevelColor returns the ANSI color code for a log level
func getLevelColor(level Level) string {
	switch level {
	case LevelDebug:
		return colorDebug
	case LevelInfo:
		return colorInfo
	case LevelWarn:
		return colorWarn
	case LevelError:
		return colorError
	case LevelFatal:
		return colorFatal
	default:
		return resetColor
	}
}

// color wraps s in the given ANSI code + reset, but only if coloring is on.
func (c *ConsoleOutput) color(code, s string) string {
	if !c.useColor {
		return s
	}
	return code + s + resetColor
}

// WriteAlert writes an alert to the console
func (c *ConsoleOutput) WriteAlert(alert Alert) error {
	formatted, err := c.formatAlert(alert)
	if err != nil {
		return fmt.Errorf("failed to format alert: %w", err)
	}
	
	c.mu.Lock()
	defer c.mu.Unlock()
	
	// Use stderr for alerts
	_, err = fmt.Fprintln(os.Stderr, formatted)
	return err
}

// formatAlert formats an alert
func (c *ConsoleOutput) formatAlert(alert Alert) (string, error) {
	entry := alert.Entry
	alertPrefix := fmt.Sprintf("ALERT [%s] %s - ", strings.ToUpper(alert.Severity), alert.Type)
	entry.Message = alertPrefix + alert.Message

	// Add alert metadata to fields
	if entry.Fields == nil {
		entry.Fields = make(map[string]interface{})
	}
	entry.Fields["alert_id"] = alert.ID
	entry.Fields["alert_severity"] = alert.Severity
	entry.Fields["alert_timestamp"] = alert.Timestamp.Format(time.RFC3339)

	formatted, err := c.formatEntry(entry)
	if err != nil {
		return "", err
	}
	// Wrap the entire alert line in bold red when color is enabled so it
	// stands out from regular log output.
	if c.useColor {
		return colorAlert + formatted + resetColor, nil
	}
	return formatted, nil
}

// Close closes the console output (no-op for console)
func (c *ConsoleOutput) Close() error {
	return nil
}

// SetLevel sets the minimum log level
func (c *ConsoleOutput) SetLevel(level Level) {
	c.minLevel = level
}

// GetLevel returns the current minimum log level
func (c *ConsoleOutput) GetLevel() Level {
	return c.minLevel
}

// FileOutput writes log entries to a file with rotation support
type FileOutput struct {
	file        *os.File
	path        string
	mu          sync.Mutex
	minLevel    Level
	config      FileOutputConfig
	currentSize int64
	redactor    *Redactor
	// bgWG tracks detached compression/cleanup goroutines so Close can wait
	// for them rather than racing with in-flight file operations.
	bgWG sync.WaitGroup
}

// NewFileOutput creates a new file output handler. Files are created with mode
// 0600 (owner-only) and parent directories with mode 0700, because log files
// routinely contain user IDs, IP addresses, and other PII.
func NewFileOutput(config FileOutputConfig, minLevel Level) (*FileOutput, error) {
	return NewFileOutputWithRedactor(config, minLevel, nil)
}

// NewFileOutputWithRedactor is like NewFileOutput but applies a redactor to
// every entry before it is written.
func NewFileOutputWithRedactor(config FileOutputConfig, minLevel Level, redactor *Redactor) (*FileOutput, error) {
	// Create directory if it doesn't exist (0700 — owner only).
	dir := filepath.Dir(config.Path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	// Open the file in append mode (0600 — owner read/write only).
	file, err := os.OpenFile(config.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to open file %s: %w", config.Path, err)
	}

	// Get current file size
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("failed to get file info: %w", err)
	}

	// Rotate if file is too large
	if info.Size() > int64(config.MaxSizeMB)*1024*1024 {
		if err := rotateFile(config); err != nil {
			file.Close()
			return nil, fmt.Errorf("failed to rotate file: %w", err)
		}
		// Reopen the file after rotation (0600 — owner only)
		file, err = os.OpenFile(config.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("failed to reopen file after rotation: %w", err)
		}
		info, _ = file.Stat()
	}

	return &FileOutput{
		file:        file,
		path:        config.Path,
		minLevel:    minLevel,
		config:      config,
		currentSize: info.Size(),
		redactor:    redactor,
	}, nil
}

// Write writes a log entry to the file
func (f *FileOutput) Write(entry LogEntry) error {
	if entry.Level < f.minLevel {
		return nil
	}

	// Redact sensitive fields before persisting.
	if f.redactor != nil {
		entry = f.redactor.Apply(entry)
	}

	formatted, err := f.formatEntry(entry)
	if err != nil {
		return fmt.Errorf("failed to format log entry: %w", err)
	}
	
	f.mu.Lock()
	defer f.mu.Unlock()
	
	// Check if rotation is needed
	estimatedSize := f.currentSize + int64(len(formatted)) + 1 // +1 for newline
	if estimatedSize > int64(f.config.MaxSizeMB)*1024*1024 {
		if err := f.rotate(); err != nil {
			return err
		}
	}
	
	// Write the log entry
	if _, err := fmt.Fprintln(f.file, formatted); err != nil {
		return fmt.Errorf("failed to write to file: %w", err)
	}
	
	// Update current size (approximate, actual size might differ due to encoding)
	f.currentSize += int64(len(formatted)) + 1
	
	return nil
}

// formatEntry formats a log entry based on the configured format
func (f *FileOutput) formatEntry(entry LogEntry) (string, error) {
	if f.config.Format == "text" {
		return f.formatText(entry)
	}
	return f.formatJSON(entry)
}

// formatJSON formats a log entry as JSON
func (f *FileOutput) formatJSON(entry LogEntry) (string, error) {
	formattedEntry := struct {
		Timestamp string                 `json:"timestamp"`
		Level     string                 `json:"level"`
		Message   string                 `json:"message"`
		Source    string                 `json:"source,omitempty"`
		RequestID string                 `json:"request_id,omitempty"`
		SessionID string                 `json:"session_id,omitempty"`
		UserID    string                 `json:"user_id,omitempty"`
		IPAddress string                 `json:"ip_address,omitempty"`
		Fields    map[string]interface{} `json:"fields,omitempty"`
	}{
		Timestamp: entry.Timestamp.Format(time.RFC3339Nano),
		Level:     entry.Level.String(),
		Message:   entry.Message,
		Source:    entry.Source,
		RequestID: entry.RequestID,
		SessionID: entry.SessionID,
		UserID:    entry.UserID,
		IPAddress: entry.IPAddress,
		Fields:    entry.Fields,
	}

	data, err := json.Marshal(formattedEntry)
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// formatText formats a log entry as plain text
func (f *FileOutput) formatText(entry LogEntry) (string, error) {
	var sb strings.Builder

	// Timestamp
	sb.WriteString(entry.Timestamp.Format("2006-01-02 15:04:05.000"))
	sb.WriteString(" ")

	// Level
	sb.WriteString(fmt.Sprintf("[%s] ", entry.Level.String()))

	// Source if present
	if entry.Source != "" {
		sb.WriteString(fmt.Sprintf("[%s] ", entry.Source))
	}

	// Message
	sb.WriteString(entry.Message)

	// Fields
	if len(entry.Fields) > 0 {
		sb.WriteString(" ")
		first := true
		for k, v := range entry.Fields {
			if !first {
				sb.WriteString(" ")
			}
			first = false
			sb.WriteString(fmt.Sprintf("%s=%v", k, v))
		}
	}

	// Context IDs
	if entry.RequestID != "" || entry.SessionID != "" || entry.UserID != "" || entry.IPAddress != "" {
		sb.WriteString(" ")
		if entry.RequestID != "" {
			sb.WriteString(fmt.Sprintf("request_id=%s", entry.RequestID))
		}
		if entry.SessionID != "" {
			if entry.RequestID != "" {
				sb.WriteString(" ")
			}
			sb.WriteString(fmt.Sprintf("session_id=%s", entry.SessionID))
		}
		if entry.UserID != "" {
			if entry.RequestID != "" || entry.SessionID != "" {
				sb.WriteString(" ")
			}
			sb.WriteString(fmt.Sprintf("user_id=%s", entry.UserID))
		}
		if entry.IPAddress != "" {
			if entry.RequestID != "" || entry.SessionID != "" || entry.UserID != "" {
				sb.WriteString(" ")
			}
			sb.WriteString(fmt.Sprintf("ip=%s", entry.IPAddress))
		}
	}

	return sb.String(), nil
}

// WriteAlert writes an alert to the file
func (f *FileOutput) WriteAlert(alert Alert) error {
	// Redact sensitive fields in the embedded log entry before persisting.
	if f.redactor != nil {
		alert.Entry = f.redactor.Apply(alert.Entry)
	}

	formatted, err := f.formatAlert(alert)
	if err != nil {
		return fmt.Errorf("failed to format alert: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, err := fmt.Fprintln(f.file, formatted); err != nil {
		return fmt.Errorf("failed to write alert to file: %w", err)
	}

	f.currentSize += int64(len(formatted)) + 1
	return nil
}

// formatAlert formats an alert
func (f *FileOutput) formatAlert(alert Alert) (string, error) {
	entry := alert.Entry
	entry.Message = fmt.Sprintf("ALERT: %s - %s", alert.Type, alert.Message)
	
	// Add alert metadata to fields
	if entry.Fields == nil {
		entry.Fields = make(map[string]interface{})
	}
	entry.Fields["alert_id"] = alert.ID
	entry.Fields["alert_type"] = alert.Type
	entry.Fields["alert_severity"] = alert.Severity
	entry.Fields["alert_timestamp"] = alert.Timestamp.Format(time.RFC3339)

	return f.formatEntry(entry)
}

// Close closes the file output and waits for any in-flight background work
// (compression, cleanup) to finish so we don't race on the file system.
func (f *FileOutput) Close() error {
	f.mu.Lock()
	var err error
	if f.file != nil {
		err = f.file.Close()
		f.file = nil
	}
	f.mu.Unlock()

	// Wait for background goroutines outside the lock to avoid deadlock.
	f.bgWG.Wait()
	return err
}

// SetLevel sets the minimum log level
func (f *FileOutput) SetLevel(level Level) {
	f.minLevel = level
}

// GetLevel returns the current minimum log level
func (f *FileOutput) GetLevel() Level {
	return f.minLevel
}

// rotate performs log rotation and tracks the detached compression/cleanup
// goroutines on f.bgWG so Close can wait for them.
func (f *FileOutput) rotate() error {
	return f.rotateTracked()
}

// rotateTracked is the tracked version of rotateFile that registers detached
// goroutines on the FileOutput's WaitGroup.
func (f *FileOutput) rotateTracked() error {
	config := f.config

	info, err := os.Stat(config.Path)
	if err != nil {
		return nil // file doesn't exist, nothing to rotate
	}
	if info.Size() <= int64(config.MaxSizeMB)*1024*1024 {
		return nil
	}

	timestamp := time.Now().Format("20060102-150405")
	ext := filepath.Ext(config.Path)
	base := strings.TrimSuffix(config.Path, ext)
	rotatedPath := fmt.Sprintf("%s.%s%s", base, timestamp, ext)

	if err := os.Rename(config.Path, rotatedPath); err != nil {
		return fmt.Errorf("failed to rename file: %w", err)
	}

	if config.Compress {
		f.bgWG.Add(1)
		go func() {
			defer f.bgWG.Done()
			compressFile(rotatedPath)
		}()
	}

	f.bgWG.Add(1)
	go func() {
		defer f.bgWG.Done()
		cleanupOldFiles(config)
	}()

	return nil
}

// rotateFile rotates the log file (standalone, untracked). Used only by
// NewFileOutputWithRedactor during construction.
func rotateFile(config FileOutputConfig) error {
	info, err := os.Stat(config.Path)
	if err != nil {
		return nil
	}
	if info.Size() <= int64(config.MaxSizeMB)*1024*1024 {
		return nil
	}

	timestamp := time.Now().Format("20060102-150405")
	ext := filepath.Ext(config.Path)
	base := strings.TrimSuffix(config.Path, ext)
	rotatedPath := fmt.Sprintf("%s.%s%s", base, timestamp, ext)

	if err := os.Rename(config.Path, rotatedPath); err != nil {
		return fmt.Errorf("failed to rename file: %w", err)
	}

	if config.Compress {
		go compressFile(rotatedPath)
	}
	go cleanupOldFiles(config)

	return nil
}

// compressFile compresses a file with gzip
func compressFile(path string) {
	src, err := os.Open(path)
	if err != nil {
		return
	}
	defer src.Close()

	// 0600 — owner only; rotated logs may contain sensitive data.
	dst, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return
	}
	defer dst.Close()
	
	gz := gzip.NewWriter(dst)
	defer gz.Close()
	
	if _, err := io.Copy(gz, src); err != nil {
		return
	}
	
	// Remove original file
	src.Close()
	os.Remove(path)
}

// cleanupOldFiles removes old log files based on configuration
func cleanupOldFiles(config FileOutputConfig) {
	// Get all files matching the pattern
	pattern := config.Path + ".*"
	files, err := filepath.Glob(pattern)
	if err != nil {
		return
	}
	
	// Filter and sort by modification time
	var oldFiles []os.FileInfo
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil {
			continue
		}
		// Skip the current log file
		if info.Name() == filepath.Base(config.Path) {
			continue
		}
		oldFiles = append(oldFiles, info)
	}
	
	// Sort by modification time (oldest first)
	sort.Slice(oldFiles, func(i, j int) bool {
		return oldFiles[i].ModTime().Before(oldFiles[j].ModTime())
	})
	
	// Remove files older than MaxAgeDays
	cutoff := time.Now().Add(-time.Duration(config.MaxAgeDays) * 24 * time.Hour)
	for _, info := range oldFiles {
		if info.ModTime().Before(cutoff) {
			os.Remove(filepath.Join(filepath.Dir(config.Path), info.Name()))
		}
	}
	
	// Keep only MaxBackups files
	if len(oldFiles) > config.MaxBackups {
		toRemove := oldFiles[:len(oldFiles)-config.MaxBackups]
		for _, info := range toRemove {
			os.Remove(filepath.Join(filepath.Dir(config.Path), info.Name()))
		}
	}
}

// Sync syncs the file to disk
func (f *FileOutput) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	
	return f.file.Sync()
}

// WebhookOutput sends alerts to a webhook URL via HTTP POST. It retries on
// 429/5xx with exponential backoff and does not retry on 4xx (other than 429).
// The URL must be HTTPS (validated at construction time by Config.Validate and
// by NewWebhookOutput).
type WebhookOutput struct {
	url        string
	parsedURL  *url.URL
	httpClient *http.Client
	minLevel   Level
	maxRetries int
	timeout    time.Duration
	redactor   *Redactor
}

// webhookHTTPClient is overridable in tests.
var webhookHTTPClient = func() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

// NewWebhookOutput creates a new webhook output handler. The URL must use HTTPS.
func NewWebhookOutput(rawURL string) (*WebhookOutput, error) {
	return NewWebhookOutputWithRedactor(rawURL, nil)
}

// NewWebhookOutputWithRedactor creates a webhook output that applies a redactor
// to the alert payload before sending.
func NewWebhookOutputWithRedactor(rawURL string, redactor *Redactor) (*WebhookOutput, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook URL: %w", err)
	}
	if parsed.Scheme != "https" {
		return nil, fmt.Errorf("webhook URL must use https (got %q)", parsed.Scheme)
	}
	return &WebhookOutput{
		url:        rawURL,
		parsedURL:  parsed,
		httpClient: webhookHTTPClient(),
		maxRetries: 3,
		timeout:    10 * time.Second,
		redactor:   redactor,
	}, nil
}

// WriteAlert sends an alert to the webhook as a JSON POST body. Retries on
// 429/5xx with exponential backoff (100ms, 200ms, 400ms). Returns the last
// error if all retries are exhausted.
func (w *WebhookOutput) WriteAlert(alert Alert) error {
	return w.WriteAlertCtx(context.Background(), alert)
}

// WriteAlertCtx is the context-aware variant. It stops retrying when ctx is
// cancelled.
func (w *WebhookOutput) WriteAlertCtx(ctx context.Context, alert Alert) error {
	if w.redactor != nil {
		alert.Entry = w.redactor.Apply(alert.Entry)
	}

	body, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}

	var lastErr error
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt <= w.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
			backoff *= 2
		}
		lastErr = w.doPost(ctx, body)
		if lastErr == nil {
			return nil
		}
		if !isRetryableWebhookError(lastErr) {
			return lastErr
		}
	}
	return fmt.Errorf("webhook POST failed after %d attempts: %w", w.maxRetries+1, lastErr)
}

// doPost performs a single HTTP POST.
func (w *WebhookOutput) doPost(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, "POST", w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	respBody, _ := io.ReadAll(resp.Body)
	return &webhookHTTPError{status: resp.StatusCode, body: string(respBody)}
}

// webhookHTTPError carries the HTTP status from a failed POST.
type webhookHTTPError struct {
	status int
	body   string
}

func (e *webhookHTTPError) Error() string {
	return fmt.Sprintf("webhook returned HTTP %d: %s", e.status, e.body)
}

// isRetryableWebhookError returns true for 429/5xx and transport errors.
func isRetryableWebhookError(err error) bool {
	var httpErr *webhookHTTPError
	if errors.As(err, &httpErr) {
		return httpErr.status == 429 || httpErr.status >= 500
	}
	// Non-HTTP error (connection refused, timeout, DNS, etc.) — retryable.
	return true
}

// Close closes the webhook output
func (w *WebhookOutput) Close() error {
	return nil
}

// SetLevel sets the minimum log level (not applicable for webhook alerts)
func (w *WebhookOutput) SetLevel(level Level) {
	w.minLevel = level
}

// GetLevel returns the current minimum log level
func (w *WebhookOutput) GetLevel() Level {
	return w.minLevel
}

// CreateOutputsFromConfig creates output handlers from configuration
func CreateOutputsFromConfig(config *Config) (*OutputManager, error) {
	manager := NewOutputManager()
	minLevel := config.GetLevel()

	// Build a redactor from config; applied to persistent sinks.
	redactor := NewRedactor(config.Redaction)

	// Console output
	if config.Output.Console.Enabled {
		console, err := NewConsoleOutput(
			config.Output.Console.Format,
			config.Output.Console.OutputStream,
			minLevel,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create console output: %w", err)
		}
		if config.Output.Console.NoColor {
			console.SetColor(false)
		}
		manager.AddOutput(console)
	}

	// File output
	if config.Output.File.Enabled {
		fileOutput, err := NewFileOutputWithRedactor(config.Output.File, minLevel, redactor)
		if err != nil {
			return nil, fmt.Errorf("failed to create file output: %w", err)
		}
		manager.AddOutput(fileOutput)
	}

	// Webhook output for alerts (if configured). The URL's scheme is verified
	// HTTPS by Config.Validate() at logger construction time, so we will only
	// send alert payloads (which may contain log details) over an encrypted
	// channel. The redactor is applied to the alert payload before sending.
	if config.Detection.WebhookURL != "" {
		webhook, err := NewWebhookOutputWithRedactor(config.Detection.WebhookURL, redactor)
		if err != nil {
			return nil, fmt.Errorf("failed to create webhook output: %w", err)
		}
		manager.AddAlertOutput(webhook)
	}

	manager.SetLevel(minLevel)
	return manager, nil
}
