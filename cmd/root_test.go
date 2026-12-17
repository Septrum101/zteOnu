package cmd

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/septrum101/zteOnu/app/factory"
)

// resetCLI restores the package-level flag values and Cobra args changed by a
// test that calls Execute.
func resetCLI(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		telnet = false
		telnetRestart = false
		proof = factory.ProofRerand22
		rootCmd.SetArgs([]string{})
	})
}

// TestInvalidProofProfileReturnsError checks that a bad --proof value is
// reported as an error from Execute instead of being swallowed by the command.
func TestInvalidProofProfileReturnsError(t *testing.T) {
	resetCLI(t)
	rootCmd.SetArgs([]string{"--proof", "bogus"})

	err := Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown proof profile") {
		t.Fatalf("Execute() error = %v, want it to mention the unknown proof profile", err)
	}
}

// TestMutuallyExclusiveTelnetFlags checks that a validation error from run() is
// returned to Cobra as well.
func TestMutuallyExclusiveTelnetFlags(t *testing.T) {
	resetCLI(t)
	rootCmd.SetArgs([]string{"--telnet", "--telnet-restart"})

	err := Execute()
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("Execute() error = %v, want a mutually exclusive flags error", err)
	}
}

// TestCLIInvalidProofExitsNonZero builds the actual binary and checks that a
// failing run exits with a non-zero status while printing the error. This is
// the regression test for the old Run handler that printed errors but left the
// process exit status at zero.
func TestCLIInvalidProofExitsNonZero(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI binary")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not available")
	}

	bin := filepath.Join(t.TempDir(), "zteonu-test")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	build := exec.CommandContext(ctx, goBin, "build", "-o", bin, ".")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	run := exec.CommandContext(ctx, bin, "--proof", "bogus")
	out, err := run.CombinedOutput()
	if err == nil {
		t.Fatalf("binary exited with status 0 for --proof bogus; output:\n%s", out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
		t.Fatalf("binary error = %v, want a non-zero exit code; output:\n%s", err, out)
	}
	if !strings.Contains(string(out), "unknown proof profile") {
		t.Errorf("output does not mention the invalid proof profile:\n%s", out)
	}
}
