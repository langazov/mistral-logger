package logger

import (
	"regexp"
	"strings"
)

// Redactor applies field-name and regex-pattern based redaction to log entries
// before they are formatted/written. It is used to keep secrets and PII out of
// persisted logs. Patterns are pre-compiled once for performance and ReDoS
// safety.
type Redactor struct {
	enabled     bool
	fieldNames  map[string]bool
	patterns    []*regexp.Regexp
	replacement string
}

// NewRedactor builds a Redactor from configuration. Invalid patterns are
// ignored (a warning could be emitted by the caller); valid patterns are
// compiled once and reused.
func NewRedactor(cfg RedactionConfig) *Redactor {
	r := &Redactor{
		enabled:     cfg.Enabled,
		fieldNames:  make(map[string]bool, len(cfg.Fields)),
		replacement: cfg.RedactionText,
	}
	if r.replacement == "" {
		r.replacement = "[REDACTED]"
	}
	for _, f := range cfg.Fields {
		r.fieldNames[strings.ToLower(f)] = true
	}
	for _, p := range cfg.Patterns {
		if re, err := regexp.Compile("(?i)" + p); err == nil {
			r.patterns = append(r.patterns, re)
		}
	}
	return r
}

// Apply returns a copy of entry with sensitive fields/values redacted.
func (r *Redactor) Apply(entry LogEntry) LogEntry {
	if r == nil || !r.enabled {
		return entry
	}

	for _, re := range r.patterns {
		if re.MatchString(entry.UserID) {
			entry.UserID = r.replacement
		}
		if re.MatchString(entry.IPAddress) {
			entry.IPAddress = r.replacement
		}
		if re.MatchString(entry.RequestID) {
			entry.RequestID = r.replacement
		}
		if re.MatchString(entry.SessionID) {
			entry.SessionID = r.replacement
		}
		if re.MatchString(entry.Message) {
			entry.Message = re.ReplaceAllString(entry.Message, r.replacement)
		}
	}

	if len(entry.Fields) > 0 {
		out := make(map[string]interface{}, len(entry.Fields))
		for k, v := range entry.Fields {
			lk := strings.ToLower(k)
			if r.fieldNames[lk] {
				out[k] = r.replacement
				continue
			}
			if s, ok := v.(string); ok {
				redacted := false
				for _, re := range r.patterns {
					if re.MatchString(s) {
						s = re.ReplaceAllString(s, r.replacement)
						redacted = true
					}
				}
				if redacted {
					out[k] = s
					continue
				}
			}
			out[k] = v
		}
		entry.Fields = out
	}

	return entry
}
