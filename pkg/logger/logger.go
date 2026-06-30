// Package logger provides a structured logging system with attack detection
// and Mistral API integration.
package logger

import (
	"fmt"
	"os"
	"sync"
)

// Logger is the main logging interface
type Logger struct {
	config      *Config
	buffer      *Buffer
	output      *OutputManager
	detector    *Detector
	mistral    *MistralClient
	minLevel   Level
	serviceName string
	mu          sync.RWMutex
	fields      Fields
	context     Context
	started    bool
	stopChan    chan struct{}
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

	// Create output manager
	outputManager, err := CreateOutputsFromConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create output manager: %w", err)
	}

	// Create Mistral client
	mistralClient, err := NewMistralClient(&config.Mistral)
	if err != nil {
		// Mistral client creation failed, but we can continue without it
		// In production, you might want to log this error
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
		mistral:    mistralClient,
		minLevel:   config.GetLevel(),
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
		// Log error
		fmt.Fprintf(os.Stderr, "Error closing outputs: %v\n", err)
	}

	l.started = false
	close(l.stopChan)

	return nil
}

// Log logs a message with the given level and fields
func (l *Logger) Log(level Level, message string, fields ...Field) {
	if level < l.minLevel {
		return
	}

	// Create log entry
	entry := NewLogEntry(level, message)
	
	// Add service name
	entry.Source = l.serviceName
	
	// Add context
	if l.context.RequestID != "" {
		entry.RequestID = l.context.RequestID
	}
	if l.context.SessionID != "" {
		entry.SessionID = l.context.SessionID
	}
	if l.context.UserID != "" {
		entry.UserID = l.context.UserID
	}
	if l.context.IPAddress != "" {
		entry.IPAddress = l.context.IPAddress
	}
	if l.context.Source != "" {
		entry.Source = l.context.Source
	}
	
	// Add stored fields
	if len(l.fields) > 0 {
		for k, v := range l.fields {
			entry.Fields[k] = v
		}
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

// Fatal logs a fatal message and panics
func (l *Logger) Fatal(message string, fields ...Field) {
	l.Log(LevelFatal, message, fields...)
	panic(message)
}

// WithField adds a field to the logger that will be included in all subsequent logs
func (l *Logger) WithField(key string, value interface{}) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	if newLogger.fields == nil {
		newLogger.fields = make(Fields)
	}
	newLogger.fields[key] = value
	return &newLogger
}

// WithFields adds multiple fields to the logger
func (l *Logger) WithFields(fields Fields) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	if newLogger.fields == nil {
		newLogger.fields = make(Fields)
	}
	for k, v := range fields {
		newLogger.fields[k] = v
	}
	return &newLogger
}

// WithRequestID adds a request ID to the logger context
func (l *Logger) WithRequestID(id string) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	newLogger.context.RequestID = id
	return &newLogger
}

// WithSessionID adds a session ID to the logger context
func (l *Logger) WithSessionID(id string) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	newLogger.context.SessionID = id
	return &newLogger
}

// WithUserID adds a user ID to the logger context
func (l *Logger) WithUserID(id string) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	newLogger.context.UserID = id
	return &newLogger
}

// WithIPAddress adds an IP address to the logger context
func (l *Logger) WithIPAddress(ip string) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	newLogger.context.IPAddress = ip
	return &newLogger
}

// WithSource adds a source to the logger context
func (l *Logger) WithSource(source string) *Logger {
	l.mu.Lock()
	defer l.mu.Unlock()

	newLogger := *l
	newLogger.context.Source = source
	return &newLogger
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

// Flush flushes the buffer
func (l *Logger) Flush() {
	if l.buffer != nil {
		l.buffer.Flush()
	}
}

// Sync syncs all outputs
func (l *Logger) Sync() error {
	// In a real implementation, this would sync all outputs
	// For now, we'll just flush the buffer
	l.Flush()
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

// Fatal logs a fatal message using the default logger and panics
func Fatal(message string, fields ...Field) {
	if l, err := GetDefaultLogger(); err == nil {
		l.Fatal(message, fields...)
	}
	panic(message)
}

// init initializes the package
func init() {
	// Initialize default logger if environment variables are set
	if os.Getenv("SERVICE_NAME") != "" || os.Getenv("MISTRAL_API_KEY") != "" {
		GetDefaultLogger()
	}
}
