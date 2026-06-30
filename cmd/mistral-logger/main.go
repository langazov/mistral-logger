// mistral-logger is a CLI tool for the mistral-logger library
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/emilo/mistral-logger/pkg/logger"
)

// Version is the version of the logger
const Version = "0.1.0"

func main() {
	// Parse command line flags
	configPath := flag.String("config", "", "Path to configuration file")
	serviceName := flag.String("service", "", "Service name")
	logLevel := flag.String("level", "info", "Log level (debug, info, warn, error, fatal)")
	input := flag.String("input", "", "Input source (stdin, file:<path>)")
	// output := flag.String("output", "console", "Output destination (console, file:<path>)")
	mistralEnabled := flag.Bool("mistral", false, "Enable Mistral API integration")
	mistralAPIKey := flag.String("mistral-api-key", "", "Mistral API key")
	mistralEndpoint := flag.String("mistral-endpoint", "https://api.mistral.ai/v1", "Mistral API endpoint")
	mistralModel := flag.String("mistral-model", "mistral-tiny", "Mistral model to use")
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
		Detection: logger.DetectionConfig{
			Enabled:    *detectionEnabled,
			AIEnabled:  *detectionAI,
			RulesPath: "rules.yaml",
		},
		Mistral: logger.MistralConfig{
			Enabled:  *mistralEnabled,
			APIKey:   *mistralAPIKey,
			Endpoint: *mistralEndpoint,
			Model:    *mistralModel,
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

	// Override with environment variables
	logger.ExpandEnv(config)

	// Create logger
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

	// Set up signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Info("Shutting down gracefully...")
		log.Flush()
		os.Exit(0)
	}()

	// Determine input source
	var reader *bufio.Reader
	
	if *input == "" || *input == "stdin" {
		reader = bufio.NewReader(os.Stdin)
		log.Info("Reading from stdin (press Ctrl+D to exit)")
	} else if strings.HasPrefix(*input, "file:") {
		filePath := strings.TrimPrefix(*input, "file:")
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
