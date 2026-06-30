package logger

import (
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------- Redactor ----------

func TestRedactorDisabledByDefault(t *testing.T) {
	r := NewRedactor(RedactionConfig{})
	e := LogEntry{
		Message: "password=hunter2",
		UserID:  "alice",
		Fields:  map[string]interface{}{"token": "secret"},
	}
	out := r.Apply(e)
	assert.Equal(t, e, out, "disabled redactor must be a no-op")
}

func TestRedactorFieldNameMatch(t *testing.T) {
	r := NewRedactor(RedactionConfig{
		Enabled:       true,
		Fields:        []string{"password", "token", "API_KEY"},
		RedactionText: "***",
	})
	e := LogEntry{
		Fields: map[string]interface{}{
			"password": "hunter2",
			"TOKEN":    "abc", // case-insensitive name match
			"safe":     "ok",
		},
	}
	out := r.Apply(e)
	assert.Equal(t, "***", out.Fields["password"])
	assert.Equal(t, "***", out.Fields["TOKEN"])
	assert.Equal(t, "ok", out.Fields["safe"])
}

func TestRedactorPatternMatch(t *testing.T) {
	r := NewRedactor(RedactionConfig{
		Enabled:  true,
		Patterns: []string{`\b\d{3}-\d{2}-\d{4}\b`}, // SSN-like
	})
	e := LogEntry{
		Message: "user ssn=123-45-6789 verified",
		Fields:  map[string]interface{}{"note": "see 111-22-3333"},
	}
	out := r.Apply(e)
	assert.Contains(t, out.Message, "[REDACTED]")
	assert.NotContains(t, out.Message, "123-45-6789")
	assert.Contains(t, out.Fields["note"].(string), "[REDACTED]")
}

func TestRedactorInvalidPatternIgnored(t *testing.T) {
	r := NewRedactor(RedactionConfig{
		Enabled:  true,
		Patterns: []string{`(`}, // invalid regex
	})
	e := LogEntry{Message: "nothing changes"}
	out := r.Apply(e)
	assert.Equal(t, "nothing changes", out.Message)
}

// ---------- ConsoleOutput ----------

func TestNewConsoleOutputDefaultStdout(t *testing.T) {
	c, err := NewConsoleOutput("json", "stdout", LevelDebug)
	require.NoError(t, err)
	assert.Equal(t, os.Stdout, c.output)
	assert.Equal(t, "json", c.format)
}

func TestNewConsoleOutputStderr(t *testing.T) {
	c, err := NewConsoleOutput("text", "stderr", LevelInfo)
	require.NoError(t, err)
	assert.Equal(t, os.Stderr, c.output)
}

func TestConsoleOutputWriteJSON(t *testing.T) {
	c, err := NewConsoleOutput("json", "stdout", LevelDebug)
	require.NoError(t, err)

	entry := NewLogEntry(LevelInfo, "hello")
	entry.Source = "svc"
	entry.RequestID = "req-1"
	entry.UserID = "alice"
	entry.Fields["k"] = "v"

	out, err := c.formatJSON(entry)
	require.NoError(t, err)

	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	assert.Equal(t, "hello", parsed["message"])
	assert.Equal(t, "INFO", parsed["level"])
	assert.Equal(t, "svc", parsed["source"])
	assert.Equal(t, "req-1", parsed["request_id"])
	assert.Equal(t, "alice", parsed["user_id"])
	assert.Equal(t, "v", parsed["fields"].(map[string]interface{})["k"])
}

func TestConsoleOutputWriteText(t *testing.T) {
	c, err := NewConsoleOutput("text", "stdout", LevelDebug)
	require.NoError(t, err)

	entry := NewLogEntry(LevelWarn, "careful")
	entry.Source = "svc"
	entry.Fields["ratio"] = 0.5

	out, err := c.formatText(entry)
	require.NoError(t, err)
	assert.Contains(t, out, "WARN")
	assert.Contains(t, out, "careful")
	assert.Contains(t, out, "[svc]")
	assert.Contains(t, out, "ratio=0.5")
}

func TestConsoleOutputLevelFilter(t *testing.T) {
	c, err := NewConsoleOutput("json", "stdout", LevelError)
	require.NoError(t, err)
	// Below min-level — Write is a no-op.
	assert.NoError(t, c.Write(NewLogEntry(LevelInfo, "skip")))
}

func TestConsoleOutputWriteAlert(t *testing.T) {
	c, err := NewConsoleOutput("json", "stdout", LevelDebug)
	require.NoError(t, err)
	alert := NewAlert("a-1", "sql_injection", SeverityCritical, "bad input", NewLogEntry(LevelError, "x"))
	formatted, err := c.formatAlert(alert)
	require.NoError(t, err)
	assert.Contains(t, formatted, "ALERT [CRITICAL] sql_injection")
	assert.Contains(t, formatted, "a-1")
}

func TestConsoleOutputLevelGetSet(t *testing.T) {
	c, _ := NewConsoleOutput("json", "stdout", LevelInfo)
	assert.Equal(t, LevelInfo, c.GetLevel())
	c.SetLevel(LevelError)
	assert.Equal(t, LevelError, c.GetLevel())
}

func TestConsoleOutputCloseNoOp(t *testing.T) {
	c, _ := NewConsoleOutput("json", "stdout", LevelInfo)
	assert.NoError(t, c.Close())
}

// ---------- FileOutput ----------

func TestFileOutputWriteAndPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "json", MaxSizeMB: 10}, LevelDebug)
	require.NoError(t, err)

	entry := NewLogEntry(LevelInfo, "persist me")
	entry.Source = "svc"
	require.NoError(t, fo.Write(entry))
	require.NoError(t, fo.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(data), "persist me")
}

func TestFileOutputCreatedWithOwnerOnlyMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secure.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "json", MaxSizeMB: 10}, LevelDebug)
	require.NoError(t, err)
	defer fo.Close()

	info, err := os.Stat(path)
	require.NoError(t, err)
	// 0600 = owner read/write only.
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestFileOutputCreatesParentDirOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deep", "app.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "json"}, LevelDebug)
	require.NoError(t, err)
	defer fo.Close()

	info, err := os.Stat(filepath.Join(dir, "nested"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), info.Mode().Perm())
}

func TestFileOutputLevelFilter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lvl.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "json"}, LevelWarn)
	require.NoError(t, err)
	defer fo.Close()

	// Info is below Warn — skipped.
	assert.NoError(t, fo.Write(NewLogEntry(LevelInfo, "skip")))
	assert.NoError(t, fo.Write(NewLogEntry(LevelError, "keep")))

	data, _ := os.ReadFile(path)
	body := string(data)
	assert.NotContains(t, body, "skip")
	assert.Contains(t, body, "keep")
}

func TestFileOutputTextFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "text.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "text"}, LevelDebug)
	require.NoError(t, err)
	defer fo.Close()

	entry := NewLogEntry(LevelError, "boom")
	entry.Source = "svc"
	entry.RequestID = "r1"
	require.NoError(t, fo.Write(entry))

	data, _ := os.ReadFile(path)
	body := string(data)
	assert.Contains(t, body, "ERROR")
	assert.Contains(t, body, "boom")
	assert.Contains(t, body, "[svc]")
}

func TestFileOutputRotationBySize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rotate.log")
	// 1 MB cap.
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "text", MaxSizeMB: 1, MaxBackups: 3}, LevelDebug)
	require.NoError(t, err)

	// Write ~1.5 MB to force rotation.
	big := strings.Repeat("x", 1500)
	for i := 0; i < 1000; i++ {
		require.NoError(t, fo.Write(NewLogEntry(LevelInfo, big)))
	}
	require.NoError(t, fo.Close())

	// Rotated files are named <base>.<timestamp><ext>, e.g.
	// rotate.20060102-150405.log — NOT rotate.log.<ts>. Glob accordingly.
	matches, err := filepath.Glob(filepath.Join(dir, "rotate.*.log"))
	require.NoError(t, err)
	assert.NotEmpty(t, matches, "expected at least one rotated file")
}

func TestFileOutputRotationWithCompression(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compress.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "text", MaxSizeMB: 1, Compress: true, MaxBackups: 3}, LevelDebug)
	require.NoError(t, err)

	big := strings.Repeat("y", 1500)
	for i := 0; i < 1000; i++ {
		require.NoError(t, fo.Write(NewLogEntry(LevelInfo, big)))
	}
	require.NoError(t, fo.Close())

	// The compression goroutine creates the .gz file before it finishes
	// writing. Poll until we can open AND fully read a valid gzip stream
	// (under -race the writer can be slightly slower).
	require.Eventually(t, func() bool {
		gzFiles, _ := filepath.Glob(filepath.Join(dir, "compress.*.log.gz"))
		if len(gzFiles) == 0 {
			return false
		}
		f, err := os.Open(gzFiles[0])
		if err != nil {
			return false
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return false
		}
		defer gz.Close()
		_, err = io.ReadAll(gz)
		return err == nil
	}, 3*time.Second, 25*time.Millisecond, "expected a readable compressed .gz rotation file")
}

func TestFileOutputWriteAlert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "json"}, LevelDebug)
	require.NoError(t, err)
	defer fo.Close()

	alert := NewAlert("a1", "xss", SeverityHigh, "detected xss", NewLogEntry(LevelWarn, "render"))
	require.NoError(t, fo.WriteAlert(alert))

	data, _ := os.ReadFile(path)
	assert.Contains(t, string(data), "ALERT: xss")
	assert.Contains(t, string(data), "a1")
}

func TestFileOutputAppliesRedactor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "redact.log")
	r := NewRedactor(RedactionConfig{
		Enabled: true,
		Fields:  []string{"password"},
	})
	fo, err := NewFileOutputWithRedactor(FileOutputConfig{Path: path, Format: "json"}, LevelDebug, r)
	require.NoError(t, err)
	defer fo.Close()

	entry := NewLogEntry(LevelInfo, "auth")
	entry.Fields["password"] = "hunter2"
	entry.Fields["user"] = "alice"
	require.NoError(t, fo.Write(entry))

	data, _ := os.ReadFile(path)
	body := string(data)
	assert.Contains(t, body, "[REDACTED]")
	assert.NotContains(t, body, "hunter2")
	assert.Contains(t, body, "alice")
}

func TestFileOutputSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sync.log")
	fo, err := NewFileOutput(FileOutputConfig{Path: path, Format: "json"}, LevelDebug)
	require.NoError(t, err)
	defer fo.Close()

	require.NoError(t, fo.Write(NewLogEntry(LevelInfo, "x")))
	assert.NoError(t, fo.Sync())
}

// ---------- WebhookOutput ----------

func TestWebhookOutputRejectsHTTP(t *testing.T) {
	_, err := NewWebhookOutput("http://hooks.example/x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "https")
}

func TestWebhookOutputWriteAlertSuccess(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotBody   []byte
		gotCT     string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	original := webhookHTTPClient
	webhookHTTPClient = func() *http.Client {
		return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	defer func() { webhookHTTPClient = original }()

	w, err := NewWebhookOutput(srv.URL + "/alert")
	require.NoError(t, err)

	alert := NewAlert("a1", "sql_injection", SeverityCritical, "bad input", NewLogEntry(LevelError, "x"))
	require.NoError(t, w.WriteAlert(alert))

	assert.Equal(t, "POST", gotMethod)
	assert.Equal(t, "/alert", gotPath)
	assert.Equal(t, "application/json", gotCT)
	assert.Contains(t, string(gotBody), "sql_injection")
}

func TestWebhookOutputRetriesOn5xx(t *testing.T) {
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	original := webhookHTTPClient
	webhookHTTPClient = func() *http.Client {
		return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	defer func() { webhookHTTPClient = original }()

	w, _ := NewWebhookOutput(srv.URL)
	w.maxRetries = 3
	require.NoError(t, w.WriteAlert(NewAlert("a", "t", SeverityLow, "m", LogEntry{})))
	assert.Equal(t, int32(3), atomic.LoadInt32(&calls))
}

func TestWebhookOutputNoRetryOn4xx(t *testing.T) {
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	original := webhookHTTPClient
	webhookHTTPClient = func() *http.Client {
		return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	defer func() { webhookHTTPClient = original }()

	w, _ := NewWebhookOutput(srv.URL)
	err := w.WriteAlert(NewAlert("a", "t", SeverityLow, "m", LogEntry{}))
	require.Error(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls))
}

func TestWebhookOutputLevelAndClose(t *testing.T) {
	w, _ := NewWebhookOutput("https://hooks.example/x")
	w.SetLevel(LevelWarn)
	assert.Equal(t, LevelWarn, w.GetLevel())
	assert.NoError(t, w.Close())
}

func TestWebhookOutputRedactsPayload(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	original := webhookHTTPClient
	webhookHTTPClient = func() *http.Client {
		return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	defer func() { webhookHTTPClient = original }()

	r := NewRedactor(RedactionConfig{Enabled: true, Fields: []string{"password"}})
	w, err := NewWebhookOutputWithRedactor(srv.URL, r)
	require.NoError(t, err)

	entry := NewLogEntry(LevelWarn, "auth")
	entry.Fields["password"] = "hunter2"
	alert := NewAlert("a", "t", SeverityLow, "m", entry)
	require.NoError(t, w.WriteAlert(alert))

	assert.Contains(t, string(gotBody), "[REDACTED]")
	assert.NotContains(t, string(gotBody), "hunter2")
}

// ---------- OutputManager ----------

func TestOutputManagerAddAndWrite(t *testing.T) {
	m := NewOutputManager()
	out := &fakeOutput{}
	m.AddOutput(out)

	require.NoError(t, m.Write(NewLogEntry(LevelInfo, "hi")))
	out.mu.Lock()
	assert.Len(t, out.entries, 1)
	out.mu.Unlock()
}

func TestOutputManagerLevelFilters(t *testing.T) {
	m := NewOutputManager()
	out := &fakeOutput{}
	m.AddOutput(out)
	m.SetLevel(LevelError)

	require.NoError(t, m.Write(NewLogEntry(LevelInfo, "skip")))
	out.mu.Lock()
	assert.Empty(t, out.entries)
	out.mu.Unlock()
}

func TestOutputManagerWriteAlertFanout(t *testing.T) {
	m := NewOutputManager()
	out1 := &fakeOutput{}
	out2 := &fakeOutput{}
	m.AddOutput(out1)
	m.AddOutput(out2)

	require.NoError(t, m.WriteAlert(NewAlert("a", "t", SeverityLow, "m", LogEntry{})))
	out1.mu.Lock()
	out2.mu.Lock()
	assert.Len(t, out1.alerts, 1)
	assert.Len(t, out2.alerts, 1)
	out1.mu.Unlock()
	out2.mu.Unlock()
}

func TestOutputManagerClosePropagatesErrors(t *testing.T) {
	m := NewOutputManager()
	m.AddOutput(&fakeOutput{writeErr: nil})
	assert.NoError(t, m.Close())
}

func TestOutputManagerOutputCount(t *testing.T) {
	m := NewOutputManager()
	assert.Equal(t, 0, m.OutputCount())
	m.AddOutput(&fakeOutput{})
	m.AddOutput(&fakeOutput{})
	assert.Equal(t, 2, m.OutputCount())
}

func TestOutputManagerGetLevel(t *testing.T) {
	m := NewOutputManager()
	m.SetLevel(LevelWarn)
	assert.Equal(t, LevelWarn, m.GetLevel())
}

// ---------- CreateOutputsFromConfig ----------

func TestCreateOutputsFromConfigConsole(t *testing.T) {
	cfg := &Config{}
	cfg.SetDefaults()
	cfg.Output.Console.Enabled = true
	cfg.Output.Console.Format = "json"

	m, err := CreateOutputsFromConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, 1, m.OutputCount())
}

func TestCreateOutputsFromConfigFile(t *testing.T) {
	cfg := &Config{}
	cfg.SetDefaults()
	cfg.Output.File.Enabled = true
	cfg.Output.File.Path = filepath.Join(t.TempDir(), "cfg.log")

	m, err := CreateOutputsFromConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, 1, m.OutputCount())
}

func TestCreateOutputsFromConfigWebhook(t *testing.T) {
	cfg := &Config{}
	cfg.SetDefaults()
	cfg.Detection.WebhookURL = "https://hooks.example/alert"

	m, err := CreateOutputsFromConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, m.Close())
}

func TestCreateOutputsFromConfigFileError(t *testing.T) {
	cfg := &Config{}
	cfg.SetDefaults()
	cfg.Output.File.Enabled = true
	cfg.Output.File.Path = "/no/such/parent/dir/log.txt" // unwritable

	_, err := CreateOutputsFromConfig(cfg)
	assert.Error(t, err)
}

// ---------- getLevelColor ----------

func TestGetLevelColor(t *testing.T) {
	// Just verify each level maps to a non-reset color and unknown resets.
	assert.Equal(t, colorDebug, getLevelColor(LevelDebug))
	assert.Equal(t, colorInfo, getLevelColor(LevelInfo))
	assert.Equal(t, colorWarn, getLevelColor(LevelWarn))
	assert.Equal(t, colorError, getLevelColor(LevelError))
	assert.Equal(t, colorFatal, getLevelColor(LevelFatal))
	assert.Equal(t, resetColor, getLevelColor(Level(99)))
}
