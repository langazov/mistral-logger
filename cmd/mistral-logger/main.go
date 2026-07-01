// mistral-logger is a CLI tool for the mistral-logger library
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/langazov/mistral-logger/pkg/logger"
)

// Version is the version of the logger. Overridden at build time via
// -ldflags "-X main.Version=v1.0.0". Defaults to "dev" for local builds.
var Version = "dev"

func main() {
	// Parse command line flags
	configPath := flag.String("config", "", "Path to configuration file")
	serviceName := flag.String("service", "", "Service name")
	logLevel := flag.String("level", "info", "Log level (debug, info, warn, error, fatal)")
	input := flag.String("input", "", "Input source (stdin, file:<path>)")
	// output := flag.String("output", "console", "Output destination (console, file:<path>)")
	mistralEnabled := flag.Bool("mistral", false, "Enable Mistral API integration")
	// SECURITY: the API key is intentionally NOT accepted as a CLI flag.
	// Process arguments are visible to all local users via `ps`/`/proc/<pid>/cmdline`
	// and shell history. Use the MISTRAL_API_KEY env var or --mistral-api-key-file instead.
	mistralAPIKeyFile := flag.String("mistral-api-key-file", "", "Path to a file containing the Mistral API key (preferred over env for mounted secrets)")
	mistralEndpoint := flag.String("mistral-endpoint", "https://api.mistral.ai/v1", "Mistral API endpoint (must be https)")
	mistralModel := flag.String("mistral-model", "mistral-tiny", "Mistral model to use")
	noColor := flag.Bool("no-color", false, "Disable ANSI color output")
	detectionEnabled := flag.Bool("detection", true, "Enable attack detection")
	detectionAI := flag.Bool("detection-ai", false, "Enable AI-based detection")
	version := flag.Bool("version", false, "Show version and exit")
	help := flag.Bool("help", false, "Show help and exit")

	flag.Parse()

	// Show version
	if *version {
		fmt.Printf("mistral-logger version %s\n", Version)
		os.Exit(0)
	}

	// Show help
	if *help {
		flag.Usage()
		os.Exit(0)
	}

	// Build configuration from flags
	config := &logger.Config{
		ServiceName: *serviceName,
		LogLevel:    *logLevel,
		Output: logger.OutputConfig{
			Console: logger.ConsoleOutputConfig{
				Enabled: true,
				Format:  "text",
				NoColor: *noColor,
			},
		},
		Detection: logger.DetectionConfig{
			Enabled:   *detectionEnabled,
			AIEnabled: *detectionAI,
			RulesPath: "rules.yaml",
		},
		Mistral: logger.MistralConfig{
			Enabled:     *mistralEnabled,
			APIKeyFile:  *mistralAPIKeyFile,
			Endpoint:    *mistralEndpoint,
			Model:       *mistralModel,
		},
		Buffer: logger.BufferConfig{
			Size:         10000,
			Workers:      10,
			FlushInterval: 5 * time.Second,
		},
	}

	// Override with config file if provided
	if *configPath != "" {
		loadedConfig, err := logger.LoadConfig(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config file: %v\n", err)
			os.Exit(1)
		}
		// Merge configurations
		if loadedConfig.ServiceName != "" {
			config.ServiceName = loadedConfig.ServiceName
		}
		if loadedConfig.LogLevel != "" {
			config.LogLevel = loadedConfig.LogLevel
		}
		if loadedConfig.Detection.Enabled {
			config.Detection = loadedConfig.Detection
		}
		if loadedConfig.Mistral.Enabled {
			config.Mistral = loadedConfig.Mistral
		}
		if loadedConfig.Output.Console.Enabled {
			config.Output.Console = loadedConfig.Output.Console
		}
		if loadedConfig.Output.File.Enabled {
			config.Output.File = loadedConfig.Output.File
		}
	}

	// Set defaults
	config.SetDefaults()

	// Resolve the API key from the file (if set) before expanding env vars.
	if config.Mistral.APIKey == "" {
		if err := logger.LoadAPIKeyFile(config); err != nil {
			fmt.Fprintf(os.Stderr, "Error loading API key file: %v\n", err)
			os.Exit(1)
		}
	}

	// Override with environment variables (restricted to an allow-list — see
	// logger.ExpandEnv).
	logger.ExpandEnv(config)

	// Create logger. New() runs config.Validate() (HTTPS endpoint, required
	// fields, etc.) and will fail loudly on misconfiguration instead of
	// proceeding in a degraded state.
	log, err := logger.New(config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating logger: %v\n", err)
		os.Exit(1)
	}

	// Start logger
	if err := log.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Error starting logger: %v\n", err)
		os.Exit(1)
	}
	defer log.Stop()

	// Set up signal handling for graceful shutdown. Triggering log.Stop()
	// ensures deferred Close()/Flush() calls actually run (previously we called
	// os.Exit(0) which skips defers, so buffered/rotated logs might never be
	// flushed/closed on shutdown).
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Info("Shutting down gracefully...")
		log.Flush()
		if err := log.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "Error stopping logger: %v\n", err)
		}
		os.Exit(0)
	}()

	// Determine input source
	var reader *bufio.Reader

	if *input == "" || *input == "stdin" {
		reader = bufio.NewReader(os.Stdin)
		log.Info("Reading from stdin (press Ctrl+D to exit)")
	} else if strings.HasPrefix(*input, "file:") {
		filePath := strings.TrimPrefix(*input, "file:")
		// Validate the path: it must resolve to somewhere under the current
		// working directory (no escaping via ../, no absolute paths pointing
		// outside the project tree). This is a defense-in-depth check for when
		// the binary is ever wrapped as a service that accepts --input values.
		if err := validateInputPath(filePath); err != nil {
			fmt.Fprintf(os.Stderr, "Invalid input file path: %v\n", err)
			os.Exit(1)
		}
		file, err := os.Open(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening file: %v\n", err)
			os.Exit(1)
		}
		defer file.Close()
		reader = bufio.NewReader(file)
		log.Info("Reading from file: " + filePath)
	} else {
		fmt.Fprintf(os.Stderr, "Invalid input source: %s\n", *input)
		flag.Usage()
		os.Exit(1)
	}

	// Read and process input
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			fmt.Fprintf(os.Stderr, "Error reading input: %v\n", err)
			break
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Parse the line as a log entry (simple format: LEVEL MESSAGE)
		parts := strings.SplitN(line, " ", 2)
		var level logger.Level
		var message string

		if len(parts) >= 1 {
			level = logger.ParseLevel(parts[0])
		}
		if len(parts) >= 2 {
			message = parts[1]
		} else {
			message = parts[0]
			level = logger.LevelInfo
		}

		// Create and log the entry
		entry := logger.NewLogEntry(level, message)
		entry.Source = config.ServiceName
		log.GetBuffer().Log(entry)
	}

	// Wait for all logs to be processed
	log.Flush()
}

// validateInputPath rejects paths that escape the current working directory
// (e.g. via ../ traversal or absolute paths to sensitive system files). This
// matters if the CLI is ever exposed beyond an interactive operator.
func validateInputPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("empty path")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return fmt.Errorf("resolve path: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get cwd: %w", err)
	}
	rel, err := filepath.Rel(cwd, abs)
	if err != nil {
		return fmt.Errorf("rel path: %w", err)
	}
	if strings.HasPrefix(rel, "..") {
		return fmt.Errorf("path escapes working directory: %s", p)
	}
	return nil
}
