// Package logger provides a structured logging system with attack detection
// and Mistral API integration.
package logger

import (
	"context"
	"fmt"
	"os"
	"sync"
)

// Logger is the main logging interface
type Logger struct {
	config       *Config
	buffer       *Buffer
	output       *OutputManager
	detector     *Detector
	mistral      *MistralClient
	minLevel     Level
	serviceName  string
	mu           sync.RWMutex
	fields       Fields
	context      Context
	started      bool
	stopChan     chan struct{}
	// PanicOnFatal, if true, makes Fatal() panic after logging (the old
	// default behavior). Off by default — libraries should not crash the host.
	// Set via SetPanicOnFatal(true) or the functional option PanicOnFatal().
	panicOnFatal bool
}

// Context holds contextual information for logging
type Context struct {
	RequestID string
	SessionID string
	UserID    string
	IPAddress string
	Source    string
}

// New creates a new Logger with the given configuration
func New(config *Config) (*Logger, error) {
	if config == nil {
		config = &Config{}
		config.SetDefaults()
	}

	// Validate the configuration up front (file paths, API key presence,
	// HTTPS endpoints, etc.). Previously this method existed but was never
	// called, allowing misconfigured deployments to proceed silently into
	// broken/degraded states.
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	// Create output manager
	outputManager, err := CreateOutputsFromConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create output manager: %w", err)
	}

	// Create Mistral client. If Mistral is enabled and the client fails to
	// initialize, surface the error rather than silently continuing with no
	// AI-based detection (a degraded security posture the operator may never
	// notice).
	var mistralClient *MistralClient
	if config.Mistral.Enabled {
		mc, err := NewMistralClient(&config.Mistral)
		if err != nil {
			return nil, fmt.Errorf("failed to create Mistral client: %w", err)
		}
		mistralClient = mc
	}

	// Create alert channel
	alertChan := make(chan Alert, config.Buffer.Size)

	// Create detector
	detector, err := NewDetector(&config.Detection, mistralClient, alertChan)
	if err != nil {
		return nil, fmt.Errorf("failed to create detector: %w", err)
	}

	// Create buffer
	logBuffer := NewBuffer(
		config.Buffer.Size,
		config.Buffer.Workers,
		outputManager,
		detector,
		config.Buffer.Size/10, // batch size
		config.Buffer.FlushInterval,
	)

	// Create logger
	logger := &Logger{
		config:      config,
		buffer:      logBuffer,
		output:      outputManager,
		detector:    detector,
		mistral:     mistralClient,
		minLevel:    config.GetLevel(),
		serviceName: config.ServiceName,
		fields:      make(Fields),
		context:     Context{},
		stopChan:    make(chan struct{}),
	}

	return logger, nil
}

// NewFromConfig creates a new Logger from a configuration file
func NewFromConfig(path string) (*Logger, error) {
	config, err := LoadConfig(path)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}

	return New(config)
}

// NewFromConfigString creates a new Logger from a YAML configuration string
func NewFromConfigString(yamlStr string) (*Logger, error) {
	config, err := LoadConfigFromString(yamlStr)
	if err != nil {
		return nil, fmt.Errorf("failed to load config from string: %w", err)
	}

	return New(config)
}

// Start starts the logger's background workers
func (l *Logger) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.started {
		return nil
	}

	// Start the buffer
	l.buffer.Start()
	l.started = true

	return nil
}

// Stop stops the logger and releases resources
func (l *Logger) Stop() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.started {
		return nil
	}

	// Stop the buffer
	l.buffer.Stop()

	// Close outputs
	if err := l.output.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "Error closing outputs: %v\n", err)
	}

	// Stop the detector's background sweeper.
	if l.detector != nil {
		l.detector.Close()
	}

	l.started = false
	close(l.stopChan)

	return nil
}

// Log logs a message with the given level and fields
func (l *Logger) Log(level Level, message string, fields ...Field) {
	// Snapshot minLevel under the read lock; SetLevel writes it under the
	// write lock.
	l.mu.RLock()
	minLevel := l.minLevel
	if level < minLevel {
		l.mu.RUnlock()
		return
	}

	// Create log entry
	entry := NewLogEntry(level, message)

	// Snapshot the logger's derived context + fields under the read lock so we
	// get a consistent view (and so concurrent WithField/WithFields cannot
	// mutate shared state while we iterate). This previously iterated l.fields
	// WITHOUT the lock, racing WithField's mutation of the shared map.
	entry.Source = l.serviceName
	ctx := l.context
	lf := l.fields
	l.mu.RUnlock()

	// Add context from the snapshot
	if ctx.RequestID != "" {
		entry.RequestID = ctx.RequestID
	}
	if ctx.SessionID != "" {
		entry.SessionID = ctx.SessionID
	}
	if ctx.UserID != "" {
		entry.UserID = ctx.UserID
	}
	if ctx.IPAddress != "" {
		entry.IPAddress = ctx.IPAddress
	}
	if ctx.Source != "" {
		entry.Source = ctx.Source
	}

	// Add stored fields (from the snapshot).
	for k, v := range lf {
		entry.Fields[k] = v
	}

	// Add provided fields
	for _, field := range fields {
		entry.Fields[field.Key] = field.Value
	}

	// Send to buffer
	l.buffer.Log(entry)
}

// Debug logs a debug message
func (l *Logger) Debug(message string, fields ...Field) {
	l.Log(LevelDebug, message, fields...)
}

// Info logs an info message
func (l *Logger) Info(message string, fields ...Field) {
	l.Log(LevelInfo, message, fields...)
}

// Warn logs a warning message
func (l *Logger) Warn(message string, fields ...Field) {
	l.Log(LevelWarn, message, fields...)
}

// Error logs an error message
func (l *Logger) Error(message string, fields ...Field) {
	l.Log(LevelError, message, fields...)
}

// Fatal logs a fatal-level message. By default it does NOT panic (libraries
// should not crash the host process). Callers who want the old panic behavior
// can set l.PanicOnFatal = true or use l.Panic().
func (l *Logger) Fatal(message string, fields ...Field) {
	l.Log(LevelFatal, message, fields...)
	if l.panicOnFatal {
		panic(message)
	}
}

// Panic logs a fatal-level message and then panics. Use this when the caller
// explicitly wants to crash the process.
func (l *Logger) Panic(message string, fields ...Field) {
	l.Log(LevelFatal, message, fields...)
	panic(message)
}

// WithField adds a field to the logger that will be included in all subsequent
// logs. The derived logger owns a deep copy of the fields map so that further
// With* calls (on either logger) cannot mutate the parent's fields — this
// prevents cross-request data leakage and the data race the previous shallow
// copy caused.
func (l *Logger) WithField(key string, value interface{}) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()

	newLogger := l.cloneLocked()
	newLogger.fields[key] = value
	return newLogger
}

// WithFields adds multiple fields to the logger. Like WithField, the fields
// map is deep-copied so the parent and child loggers do not share a map.
func (l *Logger) WithFields(fields Fields) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()

	newLogger := l.cloneLocked()
	for k, v := range fields {
		newLogger.fields[k] = v
	}
	return newLogger
}

// cloneLocked returns a derived logger with an independent copy of the fields
// map and its own mutex. The caller must hold at least l.mu.RLock().
//
// We deliberately do NOT copy l.mu (a sync.RWMutex must not be copied by
// value); instead we build a fresh Logger struct. The expensive state
// (buffer/detector/output/mistral client) is shared by pointer, which is the
// intended usage model for derived loggers.
func (l *Logger) cloneLocked() *Logger {
	// Deep-copy the fields map so the child cannot mutate the parent's map.
	newFields := make(Fields, len(l.fields)+2)
	for k, v := range l.fields {
		newFields[k] = v
	}
	return &Logger{
		config:       l.config,
		buffer:       l.buffer,
		output:       l.output,
		detector:     l.detector,
		mistral:      l.mistral,
		minLevel:     l.minLevel,
		serviceName:  l.serviceName,
		fields:       newFields,
		context:      l.context,
		stopChan:     l.stopChan,
		panicOnFatal: l.panicOnFatal,
	}
}

// WithRequestID adds a request ID to the logger context
func (l *Logger) WithRequestID(id string) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()
	newLogger := l.cloneLocked()
	newLogger.context.RequestID = id
	return newLogger
}

// WithSessionID adds a session ID to the logger context
func (l *Logger) WithSessionID(id string) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()
	newLogger := l.cloneLocked()
	newLogger.context.SessionID = id
	return newLogger
}

// WithUserID adds a user ID to the logger context
func (l *Logger) WithUserID(id string) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()
	newLogger := l.cloneLocked()
	newLogger.context.UserID = id
	return newLogger
}

// WithIPAddress adds an IP address to the logger context
func (l *Logger) WithIPAddress(ip string) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()
	newLogger := l.cloneLocked()
	newLogger.context.IPAddress = ip
	return newLogger
}

// WithSource adds a source to the logger context
func (l *Logger) WithSource(source string) *Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()
	newLogger := l.cloneLocked()
	newLogger.context.Source = source
	return newLogger
}

// SetLevel sets the minimum log level
func (l *Logger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.minLevel = level
	l.output.SetLevel(level)
}

// GetLevel returns the current minimum log level
func (l *Logger) GetLevel() Level {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.minLevel
}

// SetServiceName sets the service name
func (l *Logger) SetServiceName(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.serviceName = name
}

// GetServiceName returns the service name
func (l *Logger) GetServiceName() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.serviceName
}

// GetDetector returns the detector
func (l *Logger) GetDetector() *Detector {
	return l.detector
}

// GetMistralClient returns the Mistral client
func (l *Logger) GetMistralClient() *MistralClient {
	return l.mistral
}

// GetBuffer returns the buffer
func (l *Logger) GetBuffer() *Buffer {
	return l.buffer
}

// GetOutput returns the output manager
func (l *Logger) GetOutput() *OutputManager {
	return l.output
}

// FlushCtx flushes the buffer, respecting cancellation.
func (l *Logger) FlushCtx(ctx context.Context) {
	if l.buffer != nil {
		l.buffer.FlushCtx(ctx)
	}
}

// Flush flushes the buffer (convenience wrapper with a default timeout).
func (l *Logger) Flush() {
	if l.buffer != nil {
		l.buffer.Flush()
	}
}

// Sync syncs all outputs.
func (l *Logger) Sync(ctx context.Context) error {
	l.FlushCtx(ctx)
	return nil
}

// GetMetrics returns buffer metrics
func (l *Logger) GetMetrics() BufferMetrics {
	if l.buffer != nil {
		return l.buffer.GetMetrics()
	}
	return BufferMetrics{}
}

// AddRule adds a detection rule
func (l *Logger) AddRule(rule DetectionRule) {
	if l.detector != nil {
		l.detector.AddRule(rule)
	}
}

// RemoveRule removes a detection rule by ID
func (l *Logger) RemoveRule(id string) {
	if l.detector != nil {
		l.detector.RemoveRule(id)
	}
}

// EnableRule enables a detection rule by ID
func (l *Logger) EnableRule(id string) {
	if l.detector != nil {
		l.detector.EnableRule(id)
	}
}

// DisableRule disables a detection rule by ID
func (l *Logger) DisableRule(id string) {
	if l.detector != nil {
		l.detector.DisableRule(id)
	}
}

// GetRules returns all detection rules
func (l *Logger) GetRules() []DetectionRule {
	if l.detector != nil {
		return l.detector.GetRules()
	}
	return []DetectionRule{}
}

// DefaultLogger is the default logger instance
var defaultLogger *Logger
var defaultLoggerOnce sync.Once
var defaultLoggerInitErr error

// GetDefaultLogger returns the default logger instance
func GetDefaultLogger() (*Logger, error) {
	defaultLoggerOnce.Do(func() {
		config := GetConfigFromEnv()
		config.SetDefaults()
		defaultLogger, defaultLoggerInitErr = New(config)
		if defaultLoggerInitErr == nil {
			defaultLogger.Start()
		}
	})
	
	return defaultLogger, defaultLoggerInitErr
}

// Default returns the default logger or panics if it cannot be created
func Default() *Logger {
	logger, err := GetDefaultLogger()
	if err != nil {
		panic(fmt.Sprintf("failed to create default logger: %v", err))
	}
	return logger
}

// Package-level functions that use the default logger

// Debug logs a debug message using the default logger
func Debug(message string, fields ...Field) {
	if l, err := GetDefaultLogger(); err == nil {
		l.Debug(message, fields...)
	}
}

// Info logs an info message using the default logger
func Info(message string, fields ...Field) {
	if l, err := GetDefaultLogger(); err == nil {
		l.Info(message, fields...)
	}
}

// Warn logs a warning message using the default logger
func Warn(message string, fields ...Field) {
	if l, err := GetDefaultLogger(); err == nil {
		l.Warn(message, fields...)
	}
}

// Error logs an error message using the default logger
func Error(message string, fields ...Field) {
	if l, err := GetDefaultLogger(); err == nil {
		l.Error(message, fields...)
	}
}

// Fatal logs a fatal message using the default logger. By default it does NOT
// panic (matching (*Logger).Fatal's new behavior). Callers who want the old
// panic behavior should call Panic() instead.
func Fatal(message string, fields ...Field) {
	l, err := GetDefaultLogger()
	if err == nil && l != nil {
		l.Fatal(message, fields...)
	}
}

// Panic logs a fatal message using the default logger and then panics.
func Panic(message string, fields ...Field) {
	l, err := GetDefaultLogger()
	if err == nil && l != nil {
		l.Panic(message, fields...)
		return
	}
	panic(message)
}

// SetPanicOnFatal controls whether (*Logger).Fatal panics after logging.
// Default is false (no panic). Set to true for the old behavior.
func (l *Logger) SetPanicOnFatal(v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.panicOnFatal = v
}

// init is intentionally absent. The previous version auto-created a default
// logger on import if SERVICE_NAME or MISTRAL_API_KEY were set, which is a
// surprising side-effect for a library. Callers must call GetDefaultLogger()
// or Default() explicitly. Use Must() for convenience in main packages.
