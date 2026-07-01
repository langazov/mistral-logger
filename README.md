# Mistral Logger

A Go logger with built-in attack detection and Mistral API integration for security monitoring.

## Features

- **Structured Logging**: JSON and text output formats
- **Multiple Outputs**: Console, File, Mistral API, Webhook
- **Attack Detection**: Rule-based detection with default rules for common attacks
- **AI-Powered Analysis**: Optional integration with Mistral API for advanced threat detection
- **Async Processing**: Non-blocking logging with configurable buffer
- **Log Rotation**: Automatic file rotation with configurable size and retention
- **Rate Limiting**: Built-in rate limiting for Mistral API calls
- **Extensible**: Custom detection rules and output handlers

## Attack Detection

Built-in detection for:
- SQL Injection
- XSS (Cross-Site Scripting)
- Path Traversal
- Command Injection
- Log Poisoning
- Brute Force Attacks
- DDoS Attacks

## Installation

```bash
# Using go get
go get github.com/langazov/mistral-logger/pkg/logger

# Or clone the repository
git clone https://github.com/langazov/mistral-logger.git
cd mistral-logger
go mod tidy
```

## Quick Start

### Basic Usage

```go
package main

import (
    "github.com/langazov/mistral-logger/pkg/logger"
)

func main() {
    // Create a logger with default configuration
    log, err := logger.New(nil)
    if err != nil {
        panic(err)
    }
    defer log.Stop()

    // Start the logger
    log.Start()

    // Log messages
    log.Info("Application started", logger.Field{Key: "version", Value: "1.0.0"})
    log.Warn("High latency detected", logger.Field{Key: "duration", Value: "250ms"})
    log.Error("Failed to process request", 
        logger.Field{Key: "error", Value: "timeout"},
        logger.Field{Key: "request_id", Value: "req-123"},
    )
}
```

### With Configuration

```go
package main

import (
    "github.com/langazov/mistral-logger/pkg/logger"
)

func main() {
    config := &logger.Config{
        ServiceName: "my-service",
        LogLevel:    "info",
        Output: logger.OutputConfig{
            Console: logger.ConsoleOutputConfig{
                Enabled:    true,
                Format:      "json",
                OutputStream: "stdout",
            },
            File: logger.FileOutputConfig{
                Enabled:  true,
                Path:     "/var/log/my-service.log",
                Format:   "json",
                MaxSizeMB: 100,
                MaxBackups: 5,
            },
        },
        Detection: logger.DetectionConfig{
            Enabled: true,
            AIEnabled: true, // Enable AI-based detection
        },
        Mistral: logger.MistralConfig{
            Enabled:  true,
            APIKey:   "your-mistral-api-key",
            Model:    "mistral-tiny",
            Timeout:  30 * time.Second,
        },
    }

    log, err := logger.New(config)
    if err != nil {
        panic(err)
    }
    defer log.Stop()

    log.Start()

    // Use context-aware logging
    requestLogger := log.WithRequestID("req-456").WithUserID("user-789")
    requestLogger.Info("Processing request")
    requestLogger.Error("Request failed")
}
```

### Using CLI

```bash
# Basic usage - read from stdin
mistral-logger --service my-service --level info

# With Mistral integration
mistral-logger --service my-service --level info --mistral --mistral-api-key $MISTRAL_API_KEY

# With configuration file
mistral-logger --config config.yaml

# Read from file
mistral-logger --service my-service --input file:/var/log/app.log
```

## Configuration

### YAML Configuration

```yaml
service_name: "my-service"

log_level: "info"

output:
  console:
    enabled: true
    format: "json"
    output_stream: "stdout"
  file:
    enabled: true
    path: "/var/log/my-service.log"
    format: "json"
    max_size_mb: 100
    max_age_days: 30
    max_backups: 5
    compress: true

buffer:
  size: 10000
  workers: 10
  flush_interval: "5s"

detection:
  enabled: true
  rules_path: "rules.yaml"
  ai_enabled: true
  alert_output: "console"
  webhook_url: "https://alerts.mycompany.com/webhook"

mistral:
  enabled: true
  api_key: "${MISTRAL_API_KEY}"
  endpoint: "https://api.mistral.ai/v1"
  model: "mistral-tiny"
  timeout: "30s"
  rate_limit: 10
  retries: 3

redaction:
  enabled: true
  fields:
    - "password"
    - "token"
    - "api_key"
  redaction_text: "[REDACTED]"
```

### Environment Variables

- `SERVICE_NAME`: Service name for logs
- `LOG_LEVEL`: Minimum log level (debug, info, warn, error, fatal)
- `MISTRAL_API_KEY`: Mistral API key
- `MISTRAL_ENDPOINT`: Mistral API endpoint
- `MISTRAL_MODEL`: Mistral model to use
- `MISTRAL_ENABLED`: Enable Mistral integration (true/false)

## Custom Detection Rules

Create a YAML file with detection rules:

```yaml
rules:
  - id: custom_rule_001
    name: Custom Attack Detection
    description: Detects custom attack patterns
    severity: high
    pattern: 'custom_pattern'
    fields:
      input: true
      query: true
    enabled: true

  - id: brute_force_custom
    name: Custom Brute Force Detection
    description: Custom brute force detection
    severity: critical
    threshold: 3
    window: 1m
    fields:
      event: true
    enabled: true
```

Add rules programmatically:

```go
rule := logger.DetectionRule{
    ID:          "custom_rule_001",
    Name:        "Custom Rule",
    Description: "My custom detection rule",
    Severity:    logger.SeverityHigh,
    Pattern:     `malicious_pattern`,
    Fields:      map[string]bool{"input": true},
    Enabled:     true,
}
log.AddRule(rule)
```

## API Reference

### Logger Methods

```go
// Log levels
log.Debug(message string, fields ...logger.Field)
log.Info(message string, fields ...logger.Field)
log.Warn(message string, fields ...logger.Field)
log.Error(message string, fields ...logger.Field)
log.Fatal(message string, fields ...logger.Field) // Panics

// Context-aware logging
log.WithRequestID(id string) *Logger
log.WithSessionID(id string) *Logger
log.WithUserID(id string) *Logger
log.WithIPAddress(ip string) *Logger
log.WithSource(source string) *Logger
log.WithField(key string, value interface{}) *Logger
log.WithFields(fields logger.Fields) *Logger

// Configuration
log.SetLevel(level logger.Level)
log.SetServiceName(name string)
log.Start() error
log.Stop() error
log.Flush()
log.Sync() error

// Detection rules
log.AddRule(rule logger.DetectionRule)
log.RemoveRule(id string)
log.EnableRule(id string)
log.DisableRule(id string)
log.GetRules() []logger.DetectionRule

// Access components
log.GetDetector() *logger.Detector
log.GetMistralClient() *logger.MistralClient
log.GetBuffer() *logger.Buffer
log.GetOutput() *logger.OutputManager
```

### Detection Rule Structure

```go
type DetectionRule struct {
    ID          string            // Unique rule identifier
    Name        string            // Human-readable name
    Description string            // Rule description
    Severity    string            // critical, high, medium, low
    Pattern     string            // Regex pattern for matching
    Fields      map[string]bool  // Fields to check
    Threshold   int               // For rate-based detection
    Window      time.Duration     // Time window for threshold
    Enabled     bool              // Whether rule is active
}
```

### Alert Structure

```go
type Alert struct {
    ID        string    // Unique alert identifier
    Severity  string    // critical, high, medium, low
    Type      string    // Attack type
    Message   string    // Alert message
    Timestamp time.Time // Alert timestamp
    Entry     LogEntry  // Original log entry
    Details   map[string]interface{} // Additional details
}
```

## Security Considerations

- **API Key Security**: Always use environment variables for API keys
- **Log Redaction**: Enable redaction for sensitive fields
- **Input Sanitization**: Inputs are sanitized before sending to Mistral to prevent prompt injection
- **Rate Limiting**: Built-in rate limiting prevents API abuse

## Performance

- **Async Processing**: Non-blocking logging with configurable buffer size
- **Worker Pool**: Multiple workers process logs concurrently
- **Batching**: Logs can be batched before sending to Mistral
- **Memory Efficient**: Bounded buffer prevents memory overload

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests: `go test ./...`
5. Submit a pull request

## License

MIT License

## Acknowledgments

- Inspired by popular Go logging libraries
- Built with Mistral AI integration in mind
- Designed for security-first logging
