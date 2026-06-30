package logger

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Detector analyzes log entries for potential security attacks
type Detector struct {
	rules     []DetectionRule
	state     *DetectionState
	mistral   *MistralClient
	config    *DetectionConfig
	mu        sync.RWMutex
	alertChan chan<- Alert
}

// DetectionState tracks state for rate-based detection
type DetectionState struct {
	mu             sync.Mutex
	IPFailures     map[string][]time.Time
	IPRequestCount map[string][]time.Time
	UserFailures   map[string][]time.Time
	RateCounters   map[string]*RateCounter
}

// RateCounter tracks request rates
type RateCounter struct {
	mu        sync.Mutex
	timestamps []time.Time
	window    time.Duration
	threshold int
}

// NewRateCounter creates a new rate counter
func NewRateCounter(window time.Duration, threshold int) *RateCounter {
	return &RateCounter{
		timestamps: make([]time.Time, 0),
		window:     window,
		threshold: threshold,
	}
}

// Add adds a timestamp to the rate counter
func (rc *RateCounter) Add(t time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	// Remove old timestamps
	now := time.Now()
	validTimestamps := make([]time.Time, 0)
	for _, ts := range rc.timestamps {
		if now.Sub(ts) <= rc.window {
			validTimestamps = append(validTimestamps, ts)
		}
	}
	rc.timestamps = validTimestamps

	// Add new timestamp
	rc.timestamps = append(rc.timestamps, t)

	// Check if threshold exceeded
	return len(rc.timestamps) >= rc.threshold
}

// Count returns the current count
func (rc *RateCounter) Count() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.timestamps)
}

// NewDetectionState creates a new detection state
func NewDetectionState() *DetectionState {
	return &DetectionState{
		IPFailures:     make(map[string][]time.Time),
		IPRequestCount: make(map[string][]time.Time),
		UserFailures:   make(map[string][]time.Time),
		RateCounters:   make(map[string]*RateCounter),
	}
}

// NewDetector creates a new attack detector
func NewDetector(config *DetectionConfig, mistralClient *MistralClient, alertChan chan<- Alert) (*Detector, error) {
	detector := &Detector{
		rules:     make([]DetectionRule, 0),
		state:     NewDetectionState(),
		mistral:   mistralClient,
		config:    config,
		alertChan: alertChan,
	}

	// Load rules if configured. If a rules path is set but cannot be loaded,
	// we surface the error to stderr and fall back to default rules rather
	// than silently running with no detection. We do NOT swallow the error.
	if config != nil && config.Enabled && strings.TrimSpace(config.RulesPath) != "" {
		if err := detector.LoadRules(config.RulesPath); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to load detection rules from %q: %v; using defaults\n", config.RulesPath, err)
		}
	}

	// Add default rules if no rules loaded
	if len(detector.rules) == 0 {
		detector.AddDefaultRules()
	}

	return detector, nil
}

// rulesFile is the YAML schema for the on-disk rules file.
type rulesFile struct {
	Rules []DetectionRule `yaml:"rules"`
}

// LoadRules loads detection rules from a YAML file. Each rule's pattern is
// pre-compiled once and cached on the rule. A load failure is returned to the
// caller rather than being silently swallowed; callers should decide whether
// to fail closed (refuse to start) or fall back to defaults.
func (d *Detector) LoadRules(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("rules path is empty")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read rules file %q: %w", path, err)
	}

	var rf rulesFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return fmt.Errorf("parse rules file %q: %w", path, err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	for i := range rf.Rules {
		rf.Rules[i].SetDefaults()
		rf.Rules[i].Compile()
		d.rules = append(d.rules, rf.Rules[i])
	}

	return nil
}

// AddDefaultRules adds the default detection rules
func (d *Detector) AddDefaultRules() {
	defaultRules := []DetectionRule{
		{
			ID:          "sql_injection_001",
			Name:        "SQL Injection Attempt",
			Description: "Detects SQL injection patterns in request parameters",
			Severity:    SeverityCritical,
			Pattern:     `('|"|;|--|\b(OR|AND)\b\s+\d+\s*=\s*\d+|\b(UNION|SELECT|INSERT|DELETE|DROP|ALTER|CREATE|TRUNCATE|EXEC|EXECUTE)\b)`,
			Fields:      map[string]bool{"query": true, "params": true, "sql": true, "input": true},
			Enabled:     true,
		},
		{
			ID:          "xss_001",
			Name:        "XSS Attempt",
			Description: "Detects cross-site scripting patterns",
			Severity:    SeverityCritical,
			// Linear-time alternative to the previous nested-quantifier pattern
			// `<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>` which was
			// vulnerable to catastrophic backtracking (ReDoS).
			Pattern: `<script[\s\S]*?</script>|javascript:|on\w+\s*=|<iframe|<object|<embed|<svg[^>]*onload`,
			Fields:  map[string]bool{"input": true, "url": true, "html": true, "body": true},
			Enabled: true,
		},
		{
			ID:          "path_traversal_001",
			Name:        "Path Traversal Attempt",
			Description: "Detects path traversal patterns",
			Severity:    SeverityHigh,
			Pattern:     `(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/etc/group|/var/www|/usr/local|file://|%2e%2e%2f)`,
			Fields:      map[string]bool{"path": true, "file": true, "url": true, "input": true},
			Enabled:     true,
		},
		{
			ID:          "command_injection_001",
			Name:        "Command Injection Attempt",
			Description: "Detects command injection patterns",
			Severity:    SeverityCritical,
			// Single alternation group. (Previous pattern had a stray `)` after
			// `\$\(` which made the regex fail to compile, so the rule silently
			// never matched anything.)
			Pattern: `(;|&&|\||` + "`" + `|\${|\$\(|wget|curl|nc|netcat|sh|bash|exec|system)`,
			Fields:  map[string]bool{"cmd": true, "command": true, "input": true, "args": true},
			Enabled: true,
		},
		{
			ID:          "log_poisoning_001",
			Name:        "Log Poisoning Attempt",
			Description: "Detects log poisoning patterns",
			Severity:    SeverityMedium,
			Pattern:     `(\n|\r\n|\x00|%0a|%0d|%00)`,
			Fields:      map[string]bool{"input": true, "message": true},
			Enabled:     true,
		},
		{
			ID:          "brute_force_001",
			Name:        "Brute Force Login Attempt",
			Description: "Multiple failed login attempts from same IP",
			Severity:    SeverityHigh,
			Threshold:   5,
			Window:      5 * time.Minute,
			Fields:      map[string]bool{"event": true, "status": true},
			Enabled:     true,
		},
		{
			ID:          "ddos_001",
			Name:        "DDoS Attack",
			Description: "High request rate from a single IP",
			Severity:    SeverityHigh,
			Threshold:   100,
			Window:      1 * time.Minute,
			Fields:      map[string]bool{},
			Enabled:     true,
		},
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range defaultRules {
		defaultRules[i].Compile()
		d.rules = append(d.rules, defaultRules[i])
	}
}

// Detect analyzes a log entry for potential attacks
func (d *Detector) Detect(entry LogEntry) []Alert {
	var alerts []Alert

	// Rule-based detection
	d.mu.RLock()
	rules := d.rules
	d.mu.RUnlock()

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}

		if alert := d.matchRule(rule, entry); alert != nil {
			alerts = append(alerts, *alert)
		}
	}

	// AI-based detection
	if d.config != nil && d.config.AIEnabled && d.mistral != nil && d.mistral.IsEnabled() {
		if aiAlert, err := d.mistral.AnalyzeForAttacks(entry); err == nil && aiAlert != nil {
			alerts = append(alerts, *aiAlert)
		} else if err != nil {
			// Surface AI detection failures rather than swallowing them.
			fmt.Fprintf(os.Stderr, "mistral detection error: %v\n", err)
		}
	}

	// Send alerts to channel if configured. Use a non-blocking send so a slow
	// alert consumer cannot wedge detection; dropped alerts are reported.
	if d.alertChan != nil {
		for _, alert := range alerts {
			select {
			case d.alertChan <- alert:
			default:
				fmt.Fprintf(os.Stderr, "warning: alert channel full; dropping alert %s (%s)\n", alert.ID, alert.Type)
			}
		}
	}

	return alerts
}

// matchRule checks if a log entry matches a detection rule
func (d *Detector) matchRule(rule DetectionRule, entry LogEntry) *Alert {
	// Check if this rule applies to the entry's fields
	if len(rule.Fields) > 0 {
		fieldMatch := false
		for field := range rule.Fields {
			if _, exists := entry.Fields[field]; exists {
				fieldMatch = true
				break
			}
		}
		if !fieldMatch {
			return nil
		}
	}

	// Check pattern-based rules
	if rule.Pattern != "" {
		if d.matchPattern(rule, entry) {
			return d.createAlert(rule, entry)
		}
	}

	// Check threshold-based rules
	if rule.Threshold > 0 {
		if d.checkThresholdRule(rule, entry) {
			return d.createAlert(rule, entry)
		}
	}

	return nil
}

// matchPattern checks if any field matches the rule's compiled pattern.
func (d *Detector) matchPattern(rule DetectionRule, entry LogEntry) bool {
	// Use the rule's pre-compiled regex if available, otherwise fall back to
	// a (capped) substring check. We deliberately no longer re-compile the
	// regex on every call.
	if rule.compiledPattern == nil {
		return false
	}
	re := rule.compiledPattern

	// Check message
	if re.MatchString(entry.Message) {
		return true
	}

	// Check specific fields
	for field := range rule.Fields {
		if val, ok := entry.Fields[field]; ok {
			if str, ok := val.(string); ok {
				if re.MatchString(str) {
					return true
				}
			}
		}
	}

	// Check standard fields
	if re.MatchString(entry.RequestID) ||
		re.MatchString(entry.SessionID) ||
		re.MatchString(entry.UserID) ||
		re.MatchString(entry.IPAddress) {
		return true
	}

	return false
}

// checkThresholdRule checks rate-based rules
func (d *Detector) checkThresholdRule(rule DetectionRule, entry LogEntry) bool {
	switch rule.ID {
	case "brute_force_001":
		return d.checkBruteForceRule(rule, entry)
	case "ddos_001":
		return d.checkDDoSRule(rule, entry)
	default:
		return false
	}
}

// checkBruteForceRule checks for brute force attempts
func (d *Detector) checkBruteForceRule(rule DetectionRule, entry LogEntry) bool {
	// Check if this is a failed login
	if event, ok := entry.Fields["event"].(string); ok {
		if event == "login_failed" || event == "auth_failed" {
			ip := entry.IPAddress
			if ip == "" {
				if ipField, ok := entry.Fields["ip"].(string); ok {
					ip = ipField
				}
			}
			
			if ip != "" {
				return d.state.RecordFailure(ip, time.Now(), rule.Threshold, rule.Window)
			}
		}
	}
	return false
}

// checkDDoSRule checks for DDoS attacks
func (d *Detector) checkDDoSRule(rule DetectionRule, entry LogEntry) bool {
	ip := entry.IPAddress
	if ip == "" {
		if ipField, ok := entry.Fields["ip"].(string); ok {
			ip = ipField
		}
	}
	
	if ip != "" {
		return d.state.RecordRequest(ip, time.Now(), rule.Threshold, rule.Window)
	}
	
	return false
}

// RecordFailure records a failed attempt
func (s *DetectionState) RecordFailure(ip string, t time.Time, threshold int, window time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Get existing failures for this IP
	failures := s.IPFailures[ip]
	
	// Remove old failures
	validFailures := make([]time.Time, 0)
	now := time.Now()
	for _, ft := range failures {
		if now.Sub(ft) <= window {
			validFailures = append(validFailures, ft)
		}
	}
	
	// Add new failure
	validFailures = append(validFailures, t)
	s.IPFailures[ip] = validFailures
	
	// Check threshold
	return len(validFailures) >= threshold
}

// RecordRequest records a request
func (s *DetectionState) RecordRequest(ip string, t time.Time, threshold int, window time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Get existing requests for this IP
	requests := s.IPRequestCount[ip]
	
	// Remove old requests
	validRequests := make([]time.Time, 0)
	now := time.Now()
	for _, rt := range requests {
		if now.Sub(rt) <= window {
			validRequests = append(validRequests, rt)
		}
	}
	
	// Add new request
	validRequests = append(validRequests, t)
	s.IPRequestCount[ip] = validRequests
	
	// Check threshold
	return len(validRequests) >= threshold
}

// createAlert creates an alert from a matched rule
func (d *Detector) createAlert(rule DetectionRule, entry LogEntry) *Alert {
	alert := NewAlert(
		fmt.Sprintf("%s_%d", rule.ID, time.Now().UnixNano()),
		rule.Name,
		rule.Severity,
		rule.Description,
		entry,
	)
	
	// Add details
	if alert.Details == nil {
		alert.Details = make(map[string]interface{})
	}
	alert.Details["rule_id"] = rule.ID
	
	return &alert
}

// matchesPattern checks if a string matches a regex pattern. The input is
// capped to mitigate catastrophic backtracking (ReDoS). Prefer using a
// pre-compiled rule via (*Detector).matchPattern in hot paths.
//
// maxMatchLen bounds the suffix of the string we inspect.
const maxMatchLen = 4096

func matchesPattern(s, pattern string) bool {
	if s == "" || pattern == "" {
		return false
	}
	if len(s) > maxMatchLen {
		s = s[:maxMatchLen]
	}

	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return strings.Contains(strings.ToLower(s), strings.ToLower(pattern))
	}
	return re.MatchString(s)
}

// AddRule adds a new detection rule
func (d *Detector) AddRule(rule DetectionRule) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rule.Compile()
	d.rules = append(d.rules, rule)
}

// RemoveRule removes a rule by ID
func (d *Detector) RemoveRule(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	
	for i, rule := range d.rules {
		if rule.ID == id {
			d.rules = append(d.rules[:i], d.rules[i+1:]...)
			break
		}
	}
}

// EnableRule enables a rule by ID
func (d *Detector) EnableRule(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	
	for i := range d.rules {
		if d.rules[i].ID == id {
			d.rules[i].Enabled = true
			break
		}
	}
}

// DisableRule disables a rule by ID
func (d *Detector) DisableRule(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	
	for i := range d.rules {
		if d.rules[i].ID == id {
			d.rules[i].Enabled = false
			break
		}
	}
}

// GetRules returns all rules
func (d *Detector) GetRules() []DetectionRule {
	d.mu.RLock()
	defer d.mu.RUnlock()
	
	rules := make([]DetectionRule, len(d.rules))
	copy(rules, d.rules)
	return rules
}

// SetMistralClient sets the Mistral client for AI detection
func (d *Detector) SetMistralClient(client *MistralClient) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mistral = client
}

// SetAlertChan sets the alert channel
func (d *Detector) SetAlertChan(ch chan<- Alert) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.alertChan = ch
}
