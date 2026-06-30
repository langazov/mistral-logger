package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateInputPath_Empty(t *testing.T) {
	err := validateInputPath("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty")
}

func TestValidateInputPath_RelativeInsideCWD(t *testing.T) {
	// A relative path inside the CWD should be accepted.
	tmpFile := filepath.Join(cwd(t), "test_input_safe_to_delete.log")
	require.NoError(t, os.WriteFile(tmpFile, []byte("test"), 0644))
	defer os.Remove(tmpFile)

	// Use a relative path.
	err := validateInputPath("test_input_safe_to_delete.log")
	assert.NoError(t, err)
}

func TestValidateInputPath_EscapeViaDotDot(t *testing.T) {
	// ../../etc/passwd should be rejected.
	err := validateInputPath("../../etc/passwd")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "escapes")
}

func TestValidateInputPath_AbsoluteOutsideCWD(t *testing.T) {
	// An absolute path outside CWD should be rejected.
	err := validateInputPath("/etc/passwd")
	require.Error(t, err)
}

func TestValidateInputPath_Whitespace(t *testing.T) {
	err := validateInputPath("   ")
	require.Error(t, err)
}

// cwd returns the current working directory for tests.
func cwd(t *testing.T) string {
	t.Helper()
	d, err := os.Getwd()
	require.NoError(t, err)
	return d
}
