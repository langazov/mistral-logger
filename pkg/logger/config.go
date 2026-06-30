package logger

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the complete configuration for the logger
type Config struct {
	// ServiceName is the name of the service generating logs
	ServiceName string `yaml:"service_name" env:"SERVICE_NAME"`

	// LogLevel is the minimum log level to output
	LogLevel string `yaml:"log_level" env:"LOG_LEVEL"`

	// Output contains configuration for log outputs
	Output OutputConfig `yaml:"output"`

	// Detection contains configuration for attack detection
	Detection DetectionConfig `yaml:"detection"`

	// Mistral contains configuration for Mistral API integration
	Mistral MistralConfig `yaml:"mistral"`

	// Buffer contains configuration for the async buffer
	Buffer BufferConfig `yaml:"buffer"`

	// Redaction contains configuration for sensitive data redaction
	Redaction RedactionConfig `yaml:"redaction"`
}

// SetDefaults sets default values for the configuration
func (c *Config) SetDefaults() {
	if c.ServiceName == "" {
		c.ServiceName = "unknown"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	c.Output.SetDefaults()
	c.Detection.SetDefaults()
	c.Mistral.SetDefaults()
	c.Buffer.SetDefaults()
	c.Redaction.SetDefaults()
}

// GetLevel returns the parsed log level
func (c *Config) GetLevel() Level {
	return ParseLevel(c.LogLevel)
}

// OutputConfig contains configuration for log outputs
type OutputConfig struct {
	// Console contains configuration for console output
	Console ConsoleOutputConfig `yaml:"console"`
	// File contains configuration for file output
	File FileOutputConfig `yaml:"file"`
	// Mistral contains configuration for Mistral output
	Mistral MistralOutputConfig `yaml:"mistral"`
}

// SetDefaults sets default values for the output configuration
func (o *OutputConfig) SetDefaults() {
	o.Console.SetDefaults()
	o.File.SetDefaults()
	o.Mistral.SetDefaults()
}

// ConsoleOutputConfig contains configuration for console output
type ConsoleOutputConfig struct {
	// Enabled determines if console output is active
	Enabled bool `yaml:"enabled"`
	// Format is the output format (json, text)
	Format string `yaml:"format"`
	// OutputStream is the stream to write to (stdout, stderr)
	OutputStream string `yaml:"output_stream"`
}

// SetDefaults sets default values for the console output configuration
func (c *ConsoleOutputConfig) SetDefaults() {
	if c.Format == "" {
		c.Format = "json"
	}
	if c.OutputStream == "" {
		c.OutputStream = "stdout"
	}
}

// FileOutputConfig contains configuration for file output
type FileOutputConfig struct {
	// Enabled determines if file output is active
	Enabled bool `yaml:"enabled"`
	// Path is the path to the log file
	Path string `yaml:"path"`
	// Format is the output format (json, text)
	Format string `yaml:"format"`
	// MaxSizeMB is the maximum size of the log file in megabytes
	MaxSizeMB int `yaml:"max_size_mb"`
	// MaxAgeDays is the maximum age of log files in days
	MaxAgeDays int `yaml:"max_age_days"`
	// MaxBackups is the maximum number of old log files to retain
	MaxBackups int `yaml:"max_backups"`
	// Compress determines if old log files should be compressed
	Compress bool `yaml:"compress"`
}

// SetDefaults sets default values for the file output configuration
func (f *FileOutputConfig) SetDefaults() {
	if f.Format == "" {
		f.Format = "json"
	}
	if f.MaxSizeMB == 0 {
		f.MaxSizeMB = 100
	}
	if f.MaxAgeDays == 0 {
		f.MaxAgeDays = 30
	}
	if f.MaxBackups == 0 {
		f.MaxBackups = 5
	}
}

// MistralOutputConfig contains configuration for Mistral output
type MistralOutputConfig struct {
	// Enabled determines if Mistral output is active
	Enabled bool `yaml:"enabled"`
	// BatchSize is the number of logs to send in each batch
	BatchSize int `yaml:"batch_size"`
	// BatchTimeout is the maximum time to wait before sending a batch
	BatchTimeout time.Duration `yaml:"batch_timeout"`
}

// SetDefaults sets default values for the Mistral output configuration
func (m *MistralOutputConfig) SetDefaults() {
	if m.BatchSize == 0 {
		m.BatchSize = 10
	}
	if m.BatchTimeout == 0 {
		m.BatchTimeout = 5 * time.Second
	}
}

// DetectionConfig contains configuration for attack detection
type DetectionConfig struct {
	// Enabled determines if attack detection is active
	Enabled bool `yaml:"enabled"`
	// RulesPath is the path to the rules configuration file
	RulesPath string `yaml:"rules_path"`
	// AIEnabled determines if AI-based detection is active
	AIEnabled bool `yaml:"ai_enabled"`
	// AlertOutput is the output destination for alerts (console, file, webhook)
	AlertOutput string `yaml:"alert_output"`
	// WebhookURL is the URL for sending alerts via webhook
	WebhookURL string `yaml:"webhook_url"`
	// AlertLogPath is the path for alert logging
	AlertLogPath string `yaml:"alert_log_path"`
}

// SetDefaults sets default values for the detection configuration
func (d *DetectionConfig) SetDefaults() {
	if d.RulesPath == "" {
		d.RulesPath = "pkg/logger/rules/default_rules.yaml"
	}
	if d.AlertOutput == "" {
		d.AlertOutput = "console"
	}
}

// MistralConfig contains configuration for Mistral API integration
type MistralConfig struct {
	// APIKey is the Mistral API key
	APIKey string `yaml:"api_key" env:"MISTRAL_API_KEY"`
	// Endpoint is the Mistral API endpoint
	Endpoint string `yaml:"endpoint" env:"MISTRAL_ENDPOINT"`
	// Model is the model to use for analysis
	Model string `yaml:"model" env:"MISTRAL_MODEL"`
	// Timeout is the timeout for API requests
	Timeout time.Duration `yaml:"timeout" env:"MISTRAL_TIMEOUT"`
	// Enabled determines if Mistral integration is active
	Enabled bool `yaml:"enabled" env:"MISTRAL_ENABLED"`
	// RateLimit is the maximum number of requests per second
	RateLimit int `yaml:"rate_limit" env:"MISTRAL_RATE_LIMIT"`
	// Retries is the number of retry attempts for failed requests
	Retries int `yaml:"retries" env:"MISTRAL_RETRIES"`
	// SystemPrompt is the system prompt for AI detection
	SystemPrompt string `yaml:"system_prompt" env:"MISTRAL_SYSTEM_PROMPT"`
}

// SetDefaults sets default values for the Mistral configuration
func (m *MistralConfig) SetDefaults() {
	if m.Endpoint == "" {
		m.Endpoint = "https://api.mistral.ai/v1"
	}
	if m.Model == "" {
		m.Model = "mistral-tiny"
	}
	if m.Timeout == 0 {
		m.Timeout = 30 * time.Second
	}
	if m.RateLimit == 0 {
		m.RateLimit = 10
	}
	if m.Retries == 0 {
		m.Retries = 3
	}
	if m.SystemPrompt == "" {
		m.SystemPrompt = defaultSystemPrompt
	}
}

// BufferConfig contains configuration for the async buffer
type BufferConfig struct {
	// Size is the size of the buffer channel
	Size int `yaml:"size"`
	// Workers is the number of worker goroutines
	Workers int `yaml:"workers"`
	// FlushInterval is the interval for flushing the buffer
	FlushInterval time.Duration `yaml:"flush_interval"`
	// BlockOnFull determines if the buffer should block when full
	BlockOnFull bool `yaml:"block_on_full"`
}

// SetDefaults sets default values for the buffer configuration
func (b *BufferConfig) SetDefaults() {
	if b.Size == 0 {
		b.Size = 10000
	}
	if b.Workers == 0 {
		b.Workers = 10
	}
	if b.FlushInterval == 0 {
		b.FlushInterval = 5 * time.Second
	}
	if b.BlockOnFull == false {
		// Default to non-blocking
		b.BlockOnFull = false
	}
}

// RedactionConfig contains configuration for sensitive data redaction
type RedactionConfig struct {
	// Enabled determines if redaction is active
	Enabled bool `yaml:"enabled"`
	// Fields is a list of field names to always redact
	Fields []string `yaml:"fields"`
	// Patterns is a list of regex patterns to redact
	Patterns []string `yaml:"patterns"`
	// RedactionText is the text to use for redaction
	RedactionText string `yaml:"redaction_text"`
}

// SetDefaults sets default values for the redaction configuration
func (r *RedactionConfig) SetDefaults() {
	if r.RedactionText == "" {
		r.RedactionText = "[REDACTED]"
	}
}

// defaultSystemPrompt is the default system prompt for AI detection
const defaultSystemPrompt = `You are a security analyst assistant. Analyze log entries for potential attacks.

Attack Types to Detect:
1. SQL Injection: Look for SQL keywords (UNION, SELECT, INSERT, DELETE, DROP, OR 1=1), quotes, semicolons in query parameters
2. XSS: Look for <script>, javascript:, onerror=, onload= in input fields
3. Path Traversal: Look for ../, /etc/passwd, /var/www, file:// patterns
4. Brute Force: Multiple failed login attempts from same IP in short time
5. DDoS: High request rates from single or multiple IPs
6. Command Injection: Look for ;, &&, |, backtick, $() in command parameters
7. Log Poisoning: Look for newlines, null bytes in log fields

For each log entry, respond with JSON:
{
  "is_attack": true/false,
  "type": "sql_injection|xss|path_traversal|brute_force|ddos|command_injection|log_poisoning|other",
  "severity": "critical|high|medium|low",
  "description": "Human-readable description of the attack",
  "confidence": 0.0-1.0
}

Be strict - only flag if you're >80% confident it's an attack. If no attack is detected, return {"is_attack": false}.
`

// LoadConfig loads configuration from a YAML file
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	config.SetDefaults()

	// Override with environment variables
	if err := overrideWithEnv(&config); err != nil {
		return nil, err
	}

	return &config, nil
}

// LoadConfigFromString loads configuration from a YAML string
func LoadConfigFromString(yamlStr string) (*Config, error) {
	var config Config
	if err := yaml.Unmarshal([]byte(yamlStr), &config); err != nil {
		return nil, err
	}

	config.SetDefaults()
	return &config, nil
}

// overrideWithEnv overrides configuration values with environment variables
func overrideWithEnv(config *Config) error {
	// Handle environment variables for Mistral config
	if apiKey := os.Getenv("MISTRAL_API_KEY"); apiKey != "" && config.Mistral.APIKey == "" {
		config.Mistral.APIKey = apiKey
	}
	if endpoint := os.Getenv("MISTRAL_ENDPOINT"); endpoint != "" && config.Mistral.Endpoint == "" {
		config.Mistral.Endpoint = endpoint
	}
	if model := os.Getenv("MISTRAL_MODEL"); model != "" && config.Mistral.Model == "" {
		config.Mistral.Model = model
	}

	// Handle service name
	if serviceName := os.Getenv("SERVICE_NAME"); serviceName != "" && config.ServiceName == "" {
		config.ServiceName = serviceName
	}

	// Handle log level
	if logLevel := os.Getenv("LOG_LEVEL"); logLevel != "" && config.LogLevel == "" {
		config.LogLevel = logLevel
	}

	return nil
}

// SaveConfig saves configuration to a YAML file
func SaveConfig(path string, config *Config) error {
	data, err := yaml.Marshal(config)
	if err != nil {
		return err
	}

	// Create directory if it doesn't exist
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}

// GetConfigFromEnv creates a configuration from environment variables only
func GetConfigFromEnv() *Config {
	config := &Config{
		ServiceName: getEnv("SERVICE_NAME", "unknown"),
		LogLevel:    getEnv("LOG_LEVEL", "info"),
	}

	config.SetDefaults()

	// Override Mistral config from env
	if apiKey := os.Getenv("MISTRAL_API_KEY"); apiKey != "" {
		config.Mistral.APIKey = apiKey
	}
	if endpoint := os.Getenv("MISTRAL_ENDPOINT"); endpoint != "" {
		config.Mistral.Endpoint = endpoint
	}
	if model := os.Getenv("MISTRAL_MODEL"); model != "" {
		config.Mistral.Model = model
	}

	return config
}

// getEnv gets an environment variable with a default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// ExpandEnv expands environment variables in the configuration
func ExpandEnv(config *Config) {
	config.ServiceName = os.ExpandEnv(config.ServiceName)
	config.LogLevel = os.ExpandEnv(config.LogLevel)
	config.Output.Console.Format = os.ExpandEnv(config.Output.Console.Format)
	config.Output.Console.OutputStream = os.ExpandEnv(config.Output.Console.OutputStream)
	config.Output.File.Path = os.ExpandEnv(config.Output.File.Path)
	config.Output.File.Format = os.ExpandEnv(config.Output.File.Format)
	config.Detection.RulesPath = os.ExpandEnv(config.Detection.RulesPath)
	config.Detection.WebhookURL = os.ExpandEnv(config.Detection.WebhookURL)
	config.Detection.AlertLogPath = os.ExpandEnv(config.Detection.AlertLogPath)
	config.Mistral.APIKey = os.ExpandEnv(config.Mistral.APIKey)
	config.Mistral.Endpoint = os.ExpandEnv(config.Mistral.Endpoint)
	config.Mistral.Model = os.ExpandEnv(config.Mistral.Model)
	config.Mistral.SystemPrompt = os.ExpandEnv(config.Mistral.SystemPrompt)
}

// Validate validates the configuration and returns an error if invalid
func (c *Config) Validate() error {
	// Validate log level
	if _, err := time.ParseDuration(c.Mistral.Timeout.String()); err != nil && c.Mistral.Timeout != 0 {
		// This won't actually fail because time.Duration is already parsed
	}

	// Validate file paths
	if c.Output.File.Enabled {
		if c.Output.File.Path == "" {
			return &ConfigError{Field: "output.file.path", Message: "path is required when file output is enabled"}
		}
	}

	// Validate Mistral config
	if c.Mistral.Enabled {
		if strings.TrimSpace(c.Mistral.APIKey) == "" {
			return &ConfigError{Field: "mistral.api_key", Message: "API key is required when Mistral is enabled"}
		}
	}

	return nil
}

// ConfigError represents a configuration error
type ConfigError struct {
	Field   string
	Message string
}

func (e *ConfigError) Error() string {
	return "config: " + e.Field + ": " + e.Message
}

// GetRulesPath returns the absolute path to the rules file
func (c *Config) GetRulesPath() string {
	if filepath.IsAbs(c.Detection.RulesPath) {
		return c.Detection.RulesPath
	}
	return filepath.Join(filepath.Dir(c.Detection.RulesPath), c.Detection.RulesPath)
}
