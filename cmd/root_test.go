package cmd

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// offlineArgs points the tool at a closed loopback port. The tests that
// expect run() to fail on its flags then cannot reach an ONU at the default
// address if that validation ever moves behind the first request.
var offlineArgs = []string{"--ip", "127.0.0.1", "--port", "1"}

// resetCLI restores the package-level flag values and Cobra args changed by a
// test that calls Execute.
func resetCLI(t *testing.T) {
	t.Helper()
	oldIP, oldPort := ip, port
	oldTelnet, oldTelnetRestart, oldProof := telnet, telnetRestart, proof
	oldSilenceUsage := rootCmd.SilenceUsage
	t.Cleanup(func() {
		ip, port = oldIP, oldPort
		telnet, telnetRestart, proof = oldTelnet, oldTelnetRestart, oldProof
		rootCmd.SilenceUsage = oldSilenceUsage
		rootCmd.SetArgs([]string{})
	})
}

// TestInvalidProofProfileReturnsError checks that a bad --proof value is
// reported as an error from Execute instead of being swallowed by the command.
func TestInvalidProofProfileReturnsError(t *testing.T) {
	resetCLI(t)
	rootCmd.SetArgs(append([]string{"--proof", "bogus"}, offlineArgs...))

	err := Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown proof profile") {
		t.Fatalf("Execute() error = %v, want it to mention the unknown proof profile", err)
	}
}

// TestMutuallyExclusiveTelnetFlags checks that a validation error from run() is
// returned to Cobra as well.
func TestMutuallyExclusiveTelnetFlags(t *testing.T) {
	resetCLI(t)
	rootCmd.SetArgs(append([]string{"--telnet", "--telnet-restart"}, offlineArgs...))

	err := Execute()
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("Execute() error = %v, want a mutually exclusive flags error", err)
	}
}

// buildCLI compiles the real CLI into a temporary directory and returns its
// path.
func buildCLI(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the CLI binary")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not available")
	}

	// Windows only starts an executable whose name carries a PATHEXT
	// extension such as .exe.
	exe := "zteonu-test"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	bin := filepath.Join(t.TempDir(), exe)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	build := exec.CommandContext(ctx, goBin, "build", "-o", bin, ".")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// runCLI runs the built binary with args and returns its combined output and
// exit status, 0 when the process succeeded.
func runCLI(t *testing.T, bin string, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("running the CLI: %v\n%s", err, out)
	}
	return string(out), exitErr.ExitCode()
}

// TestCLIInvalidProofExitsNonZero builds the actual binary and checks that a
// failing run exits with a non-zero status while printing the error, and
// without the usage. This is the regression test for the old Run handler that
// printed errors but left the process exit status at zero.
func TestCLIInvalidProofExitsNonZero(t *testing.T) {
	bin := buildCLI(t)

	out, code := runCLI(t, bin, append([]string{"--proof", "bogus"}, offlineArgs...)...)
	if code == 0 {
		t.Fatalf("binary exited with status 0 for --proof bogus; output:\n%s", out)
	}
	if !strings.Contains(out, "unknown proof profile") {
		t.Errorf("output does not mention the invalid proof profile:\n%s", out)
	}
	if strings.Contains(out, "Usage:") {
		t.Errorf("a runtime error prints the usage:\n%s", out)
	}
}

// TestCLIFlagErrorShowsUsage checks that a mistyped flag is reported together
// with the usage. SilenceUsage is only set once RunE starts, so flag errors
// keep the usage while an error from run() does not print it.
func TestCLIFlagErrorShowsUsage(t *testing.T) {
	bin := buildCLI(t)

	out, code := runCLI(t, bin, "--telnt")
	if code == 0 {
		t.Fatalf("binary exited with status 0 for an unknown flag; output:\n%s", out)
	}
	if !strings.Contains(out, "unknown flag: --telnt") || !strings.Contains(out, "Usage:") {
		t.Errorf("output does not show the error and the usage:\n%s", out)
	}
}
