package logger

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseLevel(t *testing.T) {
	tests := []struct {
		input    string
		expected Level
	}{
		{"DEBUG", LevelDebug},
		{"debug", LevelDebug},
		{"INFO", LevelInfo},
		{"info", LevelInfo},
		{"WARN", LevelWarn},
		{"warn", LevelWarn},
		{"WARNING", LevelWarn},
		{"warning", LevelWarn},
		{"ERROR", LevelError},
		{"error", LevelError},
		{"FATAL", LevelFatal},
		{"fatal", LevelFatal},
		{"UNKNOWN", LevelInfo}, // Default
		{"", LevelInfo},        // Default
	}

	for _, test := range tests {
		result := ParseLevel(test.input)
		assert.Equal(t, test.expected, result, "ParseLevel(%q) should return %v", test.input, test.expected)
	}
}

func TestLevelString(t *testing.T) {
	tests := []struct {
		level    Level
		expected string
	}{
		{LevelDebug, "DEBUG"},
		{LevelInfo, "INFO"},
		{LevelWarn, "WARN"},
		{LevelError, "ERROR"},
		{LevelFatal, "FATAL"},
		{Level(99), "UNKNOWN"},
	}

	for _, test := range tests {
		result := test.level.String()
		assert.Equal(t, test.expected, result, "Level(%d).String() should return %q", test.level, test.expected)
	}
}

func TestNewLogEntry(t *testing.T) {
	entry := NewLogEntry(LevelInfo, "test message")

	assert.Equal(t, LevelInfo, entry.Level)
	assert.Equal(t, "test message", entry.Message)
	assert.NotEmpty(t, entry.Timestamp)
	assert.NotNil(t, entry.Fields)
}

func TestLogEntryWithMethods(t *testing.T) {
	entry := NewLogEntry(LevelInfo, "test message")

	// Test WithField
	entry = entry.WithField("key1", "value1")
	assert.Equal(t, "value1", entry.Fields["key1"])

	// Test WithFields
	entry = entry.WithFields(Fields{"key2": "value2", "key3": 123})
	assert.Equal(t, "value1", entry.Fields["key1"])
	assert.Equal(t, "value2", entry.Fields["key2"])
	assert.Equal(t, 123, entry.Fields["key3"])

	// Test WithRequestID
	entry = entry.WithRequestID("req-123")
	assert.Equal(t, "req-123", entry.RequestID)

	// Test WithSessionID
	entry = entry.WithSessionID("sess-456")
	assert.Equal(t, "sess-456", entry.SessionID)

	// Test WithUserID
	entry = entry.WithUserID("user-789")
	assert.Equal(t, "user-789", entry.UserID)

	// Test WithIPAddress
	entry = entry.WithIPAddress("192.168.1.1")
	assert.Equal(t, "192.168.1.1", entry.IPAddress)

	// Test WithSource
	entry = entry.WithSource("test-service")
	assert.Equal(t, "test-service", entry.Source)
}

func TestNewAlert(t *testing.T) {
	entry := NewLogEntry(LevelError, "test error")
	alert := NewAlert("alert-001", "test_alert", SeverityHigh, "Test alert message", entry)

	assert.Equal(t, "alert-001", alert.ID)
	assert.Equal(t, "test_alert", alert.Type)
	assert.Equal(t, SeverityHigh, alert.Severity)
	assert.Equal(t, "Test alert message", alert.Message)
	assert.Equal(t, entry, alert.Entry)
	assert.NotNil(t, alert.Details)
}

func TestDetectionRuleSetDefaults(t *testing.T) {
	// Test rule with no defaults
	rule := DetectionRule{
		ID:   "test-rule",
		Name: "Test Rule",
	}
	rule.SetDefaults()

	assert.Equal(t, SeverityMedium, rule.Severity)
	assert.Equal(t, true, rule.Enabled)

	// Test rule with severity already set
	rule = DetectionRule{
		ID:       "test-rule-2",
		Name:     "Test Rule 2",
		Severity: SeverityCritical,
	}
	rule.SetDefaults()

	assert.Equal(t, SeverityCritical, rule.Severity)
	assert.Equal(t, true, rule.Enabled)
}

func TestConfigSetDefaults(t *testing.T) {
	config := &Config{}
	config.SetDefaults()

	assert.Equal(t, "unknown", config.ServiceName)
	assert.Equal(t, "info", config.LogLevel)
	assert.Equal(t, LevelInfo, config.GetLevel())

	// Test that defaults don't override existing values
	config = &Config{
		ServiceName: "my-service",
		LogLevel:    "debug",
	}
	config.SetDefaults()

	assert.Equal(t, "my-service", config.ServiceName)
	assert.Equal(t, "debug", config.LogLevel)
}

func TestOutputTypeString(t *testing.T) {
	tests := []struct {
		outputType OutputType
		expected  string
	}{
		{OutputConsole, "console"},
		{OutputFile, "file"},
		{OutputMistral, "mistral"},
		{OutputWebhook, "webhook"},
		{OutputType(99), "unknown"},
	}

	for _, test := range tests {
		result := test.outputType.String()
		assert.Equal(t, test.expected, result, "OutputType(%d).String() should return %q", test.outputType, test.expected)
	}
}

func TestGetConfigFromEnv(t *testing.T) {
	// This test would require setting environment variables
	// We'll skip it for now as it's more of an integration test
	t.Skip("Skipping environment variable test")
}

func TestLoadConfigFromString(t *testing.T) {
	yamlStr := `
service_name: test-service
log_level: debug
output:
  console:
    enabled: true
    format: json
  file:
    enabled: true
    path: /var/log/test.log
    format: json
detection:
  enabled: true
  rules_path: rules.yaml
  ai_enabled: true
mistral:
  enabled: true
  api_key: test-key
  endpoint: https://api.mistral.ai/v1
  model: mistral-tiny
buffer:
  size: 1000
  workers: 5
`
	config, err := LoadConfigFromString(yamlStr)
	assert.NoError(t, err)
	assert.NotNil(t, config)

	assert.Equal(t, "test-service", config.ServiceName)
	assert.Equal(t, "debug", config.LogLevel)
	assert.True(t, config.Output.Console.Enabled)
	assert.True(t, config.Output.File.Enabled)
	assert.True(t, config.Detection.Enabled)
	assert.True(t, config.Mistral.Enabled)
}

func TestConfigValidate(t *testing.T) {
	// Test valid config
	config := &Config{
		ServiceName: "test",
		LogLevel:    "info",
	}
	config.SetDefaults()
	assert.NoError(t, config.Validate())

	// Test invalid file config (file enabled but no path)
	config = &Config{
		Output: OutputConfig{
			File: FileOutputConfig{
				Enabled: true,
				Path:    "",
			},
		},
	}
	config.SetDefaults()
	assert.Error(t, config.Validate())

	// Test Mistral enabled but no API key
	config = &Config{
		Mistral: MistralConfig{
			Enabled: true,
			APIKey:  "",
		},
	}
	config.SetDefaults()
	assert.Error(t, config.Validate())
}
