package logger

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// ---------- LoadConfig (from file) ----------

func TestLoadConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yamlStr := `service_name: api
log_level: warn
output:
  console:
    enabled: true
    format: text
detection:
  enabled: true
  ai_enabled: true
buffer:
  size: 500
  workers: 3
`
	require.NoError(t, os.WriteFile(path, []byte(yamlStr), 0600))

	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.NotNil(t, cfg)

	assert.Equal(t, "api", cfg.ServiceName)
	assert.Equal(t, "warn", cfg.LogLevel)
	assert.True(t, cfg.Output.Console.Enabled)
	assert.Equal(t, "text", cfg.Output.Console.Format)
	assert.True(t, cfg.Detection.Enabled)
	assert.True(t, cfg.Detection.AIEnabled)
	assert.Equal(t, 500, cfg.Buffer.Size)
	assert.Equal(t, 3, cfg.Buffer.Workers)
}

func TestLoadConfigMissingFile(t *testing.T) {
	_, err := LoadConfig(filepath.Join(t.TempDir(), "nope.yaml"))
	require.Error(t, err)
}

func TestLoadConfigInvalidYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	require.NoError(t, os.WriteFile(path, []byte("service_name: [unclosed"), 0600))
	_, err := LoadConfig(path)
	require.Error(t, err)
}

// ---------- LoadConfigFromString ----------

func TestLoadConfigFromStringAppliesDefaults(t *testing.T) {
	cfg, err := LoadConfigFromString("service_name: x")
	require.NoError(t, err)
	assert.Equal(t, "x", cfg.ServiceName)
	// Defaults applied.
	assert.Equal(t, "info", cfg.LogLevel)
	assert.Equal(t, "https://api.mistral.ai/v1", cfg.Mistral.Endpoint)
	assert.Equal(t, 10000, cfg.Buffer.Size)
}

func TestLoadConfigFromStringEmpty(t *testing.T) {
	cfg, err := LoadConfigFromString("")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "unknown", cfg.ServiceName)
}

// ---------- LoadAPIKeyFile ----------

func TestLoadAPIKeyFileReadsAndTrims(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	// Includes a trailing newline (common for mounted secrets).
	require.NoError(t, os.WriteFile(keyPath, []byte("  secret-key-123\n"), 0600))

	cfg := &Config{Mistral: MistralConfig{APIKeyFile: keyPath}}
	require.NoError(t, LoadAPIKeyFile(cfg))
	assert.Equal(t, "secret-key-123", cfg.Mistral.APIKey)
}

func TestLoadAPIKeyFileEmptyPathNoOp(t *testing.T) {
	cfg := &Config{Mistral: MistralConfig{APIKey: "existing"}}
	require.NoError(t, LoadAPIKeyFile(cfg))
	assert.Equal(t, "existing", cfg.Mistral.APIKey, "empty path should not overwrite")
}

func TestLoadAPIKeyFileMissingFile(t *testing.T) {
	cfg := &Config{Mistral: MistralConfig{APIKeyFile: "/no/such/file"}}
	err := LoadAPIKeyFile(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "api_key_file")
}

func TestLoadAPIKeyFileEmptyContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(path, []byte("   \n\n"), 0600))
	cfg := &Config{Mistral: MistralConfig{APIKeyFile: path}}
	err := LoadAPIKeyFile(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty")
}

// ---------- overrideWithEnv ----------

func TestOverrideWithEnv(t *testing.T) {
	t.Setenv("MISTRAL_API_KEY", "env-key")
	t.Setenv("MISTRAL_MODEL", "env-model")
	t.Setenv("SERVICE_NAME", "env-svc")
	t.Setenv("LOG_LEVEL", "debug")

	// Don't call SetDefaults — overrideWithEnv only fills empty fields.
	cfg := &Config{}
	require.NoError(t, overrideWithEnv(cfg))

	assert.Equal(t, "env-key", cfg.Mistral.APIKey)
	assert.Equal(t, "env-model", cfg.Mistral.Model)
	assert.Equal(t, "env-svc", cfg.ServiceName)
	assert.Equal(t, "debug", cfg.LogLevel)
}

func TestOverrideWithEnvDoesNotClobberExisting(t *testing.T) {
	t.Setenv("MISTRAL_API_KEY", "env-key")
	cfg := &Config{Mistral: MistralConfig{APIKey: "explicit"}}
	cfg.SetDefaults()
	require.NoError(t, overrideWithEnv(cfg))
	assert.Equal(t, "explicit", cfg.Mistral.APIKey, "explicit config should win over env")
}

// ---------- GetConfigFromEnv ----------

func TestGetConfigFromEnv(t *testing.T) {
	t.Setenv("SERVICE_NAME", "env-svc")
	t.Setenv("MISTRAL_API_KEY", "env-key")
	t.Setenv("MISTRAL_ENDPOINT", "https://api.mistral.ai/v1")
	t.Setenv("MISTRAL_MODEL", "mistral-medium")

	cfg := GetConfigFromEnv()
	assert.Equal(t, "env-svc", cfg.ServiceName)
	assert.Equal(t, "env-key", cfg.Mistral.APIKey)
	assert.Equal(t, "mistral-medium", cfg.Mistral.Model)
}

func TestGetConfigFromEnvDefaults(t *testing.T) {
	// Clear env (best-effort).
	t.Setenv("SERVICE_NAME", "")
	cfg := GetConfigFromEnv()
	assert.Equal(t, "unknown", cfg.ServiceName)
	assert.Equal(t, "info", cfg.LogLevel)
}

// ---------- getEnv helper ----------

func TestGetEnvWithDefault(t *testing.T) {
	t.Setenv("ML_TEST_VAR", "value")
	assert.Equal(t, "value", getEnv("ML_TEST_VAR", "fallback"))
	assert.Equal(t, "fallback", getEnv("ML_TEST_MISSING", "fallback"))
}

// ---------- SaveConfig ----------

func TestSaveConfigAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rt.yaml")

	original := &Config{
		ServiceName: "rt-svc",
		LogLevel:    "warn",
		Mistral: MistralConfig{
			Enabled:  false,
			APIKey:   "should-not-persist",
			Endpoint: "https://api.mistral.ai/v1",
			Model:    "mistral-tiny",
		},
	}
	original.SetDefaults()
	require.NoError(t, SaveConfig(path, original))

	loaded, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "rt-svc", loaded.ServiceName)
	assert.Equal(t, "warn", loaded.LogLevel)
	// Key is redacted in the file; the placeholder is expanded on load to "".
	assert.NotEqual(t, "should-not-persist", loaded.Mistral.APIKey)
}

func TestSaveConfigCreatesParentDirs(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "a", "b", "config.yaml")
	cfg := &Config{}
	cfg.SetDefaults()
	require.NoError(t, SaveConfig(nested, cfg))

	info, err := os.Stat(filepath.Join(dir, "a"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), info.Mode().Perm())
}

// ---------- Validate ----------

func TestValidateDisabledMistralNoKeyRequired(t *testing.T) {
	cfg := &Config{Mistral: MistralConfig{Enabled: false}}
	cfg.SetDefaults()
	assert.NoError(t, cfg.Validate())
}

func TestValidateFileOutputRequiresPath(t *testing.T) {
	cfg := &Config{Output: OutputConfig{File: FileOutputConfig{Enabled: true}}}
	cfg.SetDefaults()
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output.file.path")
}

func TestValidateAPIKeyFileAcceptable(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	require.NoError(t, os.WriteFile(keyPath, []byte("k"), 0600))

	cfg := &Config{Mistral: MistralConfig{
		Enabled:    true,
		APIKeyFile: keyPath,
	}}
	cfg.SetDefaults()
	assert.NoError(t, cfg.Validate(), "api_key_file should satisfy the key requirement")
}

func TestConfigErrorString(t *testing.T) {
	e := &ConfigError{Field: "x.y", Message: "bad"}
	assert.Equal(t, "config: x.y: bad", e.Error())
}

// ---------- Config subsection SetDefaults coverage ----------

func TestMistralConfigSetDefaults(t *testing.T) {
	m := &MistralConfig{}
	m.SetDefaults()
	assert.Equal(t, "https://api.mistral.ai/v1", m.Endpoint)
	assert.Equal(t, "mistral-tiny", m.Model)
	assert.Equal(t, 30*time.Second, m.Timeout)
	assert.Equal(t, 10, m.RateLimit)
	assert.Equal(t, 3, m.Retries)
	assert.NotEmpty(t, m.SystemPrompt)
}

func TestBufferConfigSetDefaults(t *testing.T) {
	b := &BufferConfig{}
	b.SetDefaults()
	assert.Equal(t, 10000, b.Size)
	assert.Equal(t, 10, b.Workers)
	assert.Equal(t, 5*time.Second, b.FlushInterval)
}

func TestDetectionConfigSetDefaults(t *testing.T) {
	d := &DetectionConfig{}
	d.SetDefaults()
	assert.NotEmpty(t, d.RulesPath)
	assert.Equal(t, "console", d.AlertOutput)
}

func TestRedactionConfigSetDefaults(t *testing.T) {
	r := &RedactionConfig{}
	r.SetDefaults()
	assert.Equal(t, "[REDACTED]", r.RedactionText)
}

// ---------- GetRulesPath ----------

func TestGetRulesPathAbsoluteUnchanged(t *testing.T) {
	cfg := &Config{Detection: DetectionConfig{RulesPath: "/etc/rules.yaml"}}
	assert.Equal(t, "/etc/rules.yaml", cfg.GetRulesPath())
}

func TestGetRulesPathEmpty(t *testing.T) {
	cfg := &Config{}
	assert.Equal(t, "", cfg.GetRulesPath())
}

// ---------- YAML tag round-trip for new fields ----------

func TestMistralConfigYAMLTags(t *testing.T) {
	original := MistralConfig{
		APIKeyFile:          "/run/secrets/key",
		AllowCustomEndpoint: true,
		Endpoint:            "https://api.mistral.ai/v1",
	}
	data, err := yaml.Marshal(original)
	require.NoError(t, err)
	var decoded MistralConfig
	require.NoError(t, yaml.Unmarshal(data, &decoded))
	assert.Equal(t, "/run/secrets/key", decoded.APIKeyFile)
	assert.True(t, decoded.AllowCustomEndpoint)
}
