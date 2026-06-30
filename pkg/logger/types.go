// Package logger provides a structured logging system with attack detection
// and Mistral API integration.
package logger

import (
	"regexp"
	"time"
)

// Level represents the severity level of a log entry
type Level int

const (
	// LevelDebug is used for debug messages
	LevelDebug Level = iota
	// LevelInfo is used for informational messages
	LevelInfo
	// LevelWarn is used for warning messages
	LevelWarn
	// LevelError is used for error messages
	LevelError
	// LevelFatal is used for fatal errors that cause termination
	LevelFatal
)

// String returns the string representation of the log level
func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	case LevelFatal:
		return "FATAL"
	default:
		return "UNKNOWN"
	}
}

// ParseLevel parses a string into a Level
func ParseLevel(s string) Level {
	switch s {
	case "DEBUG", "debug":
		return LevelDebug
	case "INFO", "info":
		return LevelInfo
	case "WARN", "warn", "WARNING", "warning":
		return LevelWarn
	case "ERROR", "error":
		return LevelError
	case "FATAL", "fatal":
		return LevelFatal
	default:
		return LevelInfo
	}
}

// LogEntry represents a structured log entry
type LogEntry struct {
	Timestamp  time.Time              `json:"timestamp"`
	Level      Level                  `json:"level"`
	Message    string                 `json:"message"`
	Fields     map[string]interface{} `json:"fields,omitempty"`
	Source     string                 `json:"source,omitempty"`     // service name
	RequestID  string                 `json:"request_id,omitempty"`
	SessionID  string                 `json:"session_id,omitempty"`
	UserID     string                 `json:"user_id,omitempty"`
	IPAddress  string                 `json:"ip_address,omitempty"`
}

// NewLogEntry creates a new LogEntry with the current timestamp
func NewLogEntry(level Level, message string) LogEntry {
	return LogEntry{
		Timestamp: time.Now().UTC(),
		Level:     level,
		Message:   message,
		Fields:    make(map[string]interface{}),
	}
}

// WithField adds a field to the log entry
func (e LogEntry) WithField(key string, value interface{}) LogEntry {
	if e.Fields == nil {
		e.Fields = make(map[string]interface{})
	}
	e.Fields[key] = value
	return e
}

// WithFields adds multiple fields to the log entry
func (e LogEntry) WithFields(fields Fields) LogEntry {
	if e.Fields == nil {
		e.Fields = make(map[string]interface{})
	}
	for k, v := range fields {
		e.Fields[k] = v
	}
	return e
}

// WithRequestID adds a request ID to the log entry
func (e LogEntry) WithRequestID(id string) LogEntry {
	e.RequestID = id
	return e
}

// WithSessionID adds a session ID to the log entry
func (e LogEntry) WithSessionID(id string) LogEntry {
	e.SessionID = id
	return e
}

// WithUserID adds a user ID to the log entry
func (e LogEntry) WithUserID(id string) LogEntry {
	e.UserID = id
	return e
}

// WithIPAddress adds an IP address to the log entry
func (e LogEntry) WithIPAddress(ip string) LogEntry {
	e.IPAddress = ip
	return e
}

// WithSource adds a source to the log entry
func (e LogEntry) WithSource(source string) LogEntry {
	e.Source = source
	return e
}

// Field represents a single log field
type Field struct {
	Key   string
	Value interface{}
}

// Fields represents a collection of log fields
type Fields map[string]interface{}

// Alert represents a security alert generated from log analysis
type Alert struct {
	ID        string    `json:"id"`
	Severity  string    `json:"severity"`  // critical, high, medium, low
	Type      string    `json:"type"`      // sql_injection, xss, brute_force, etc.
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
	Entry     LogEntry  `json:"log_entry"`
	Details   map[string]interface{} `json:"details,omitempty"`
}

// NewAlert creates a new Alert
func NewAlert(id, alertType, severity, message string, entry LogEntry) Alert {
	return Alert{
		ID:        id,
		Severity:  severity,
		Type:      alertType,
		Message:   message,
		Timestamp: time.Now().UTC(),
		Entry:     entry,
		Details:   make(map[string]interface{}),
	}
}

// AlertSeverity constants
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// DetectionRule represents a rule for detecting attacks
type DetectionRule struct {
	ID          string            `yaml:"id" json:"id"`
	Name        string            `yaml:"name" json:"name"`
	Description string            `yaml:"description" json:"description"`
	Severity    string            `yaml:"severity" json:"severity"`
	Pattern     string            `yaml:"pattern,omitempty" json:"pattern,omitempty"` // Regex pattern
	Fields      map[string]bool  `yaml:"fields,omitempty" json:"fields,omitempty"` // Fields to check
	Threshold   int               `yaml:"threshold,omitempty" json:"threshold,omitempty"` // For rate-based detection
	Window      time.Duration     `yaml:"window,omitempty" json:"window,omitempty"`   // Time window for threshold
	Enabled     bool              `yaml:"enabled,omitempty" json:"enabled,omitempty"` // Default: true

	// compiledPattern is the pre-compiled regex for Pattern (not serialized).
	// Pre-compiling once at load time avoids a regex compile on every field of
	// every log entry and mitigates ReDoS amplification.
	compiledPattern *regexp.Regexp `yaml:"-" json:"-"`
}

// Compile compiles the rule's Pattern once and caches it. It must be called
// before the rule is used for matching. Calling Compile on a rule without a
// pattern or with an invalid pattern is a no-op (the rule will fall back to
// substring matching).
func (r *DetectionRule) Compile() {
	if r.Pattern == "" {
		return
	}
	re, err := regexp.Compile("(?i)" + r.Pattern)
	if err == nil {
		r.compiledPattern = re
	}
}

// SetDefaults sets default values for the rule
func (r *DetectionRule) SetDefaults() {
	if r.Severity == "" {
		r.Severity = SeverityMedium
	}
	if r.Enabled == false {
		// Default to enabled if not specified
		r.Enabled = true
	}
}

// OutputType represents the type of log output
type OutputType int

const (
	// OutputConsole writes logs to stdout/stderr
	OutputConsole OutputType = iota
	// OutputFile writes logs to a file
	OutputFile
	// OutputMistral sends logs to Mistral API
	OutputMistral
	// OutputWebhook sends alerts to a webhook
	OutputWebhook
)

// String returns the string representation of the output type
func (o OutputType) String() string {
	switch o {
	case OutputConsole:
		return "console"
	case OutputFile:
		return "file"
	case OutputMistral:
		return "mistral"
	case OutputWebhook:
		return "webhook"
	default:
		return "unknown"
	}
}
