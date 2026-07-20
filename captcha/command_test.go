package captcha

import (
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
)

func TestCommandSolverOneLineNormalizationPermissionsAndCleanup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "image-path.txt")
	t.Setenv("GO_WANT_CAPTCHA_HELPER", "1")
	t.Setenv("CAPTCHA_HELPER_OUTPUT", "۱۲٣\n")
	t.Setenv("CAPTCHA_HELPER_MARKER", marker)
	solver := CommandSolver{
		Path:  os.Args[0],
		Args:  []string{"-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder},
		Score: MinimumCommandExactStringAccuracy,
	}
	result, err := solver.Solve(context.Background(), Challenge{
		Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 3, 3, "0123456789"),
	})
	if err != nil || result.Text != "123" || result.Method != "command" || result.Score != MinimumCommandExactStringAccuracy {
		t.Fatalf("Solve() = %+v, %v", result, err)
	}
	usedPathBytes, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	usedPath := string(usedPathBytes)
	if _, err := os.Stat(usedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary image still exists at %q: %v", usedPath, err)
	}
	if _, err := os.Stat(filepath.Dir(usedPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private temporary directory still exists: %v", err)
	}
}

func TestCommandSolverRejectsMultilineAndRedactsExecutionFailure(t *testing.T) {
	challenge := Challenge{Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 3, 3, "0123456789")}
	t.Setenv("GO_WANT_CAPTCHA_HELPER", "1")
	t.Setenv("CAPTCHA_HELPER_OUTPUT", "123\n456\n")
	solver := CommandSolver{Path: os.Args[0], Args: []string{"-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder}, Score: 1}
	if _, err := solver.Solve(context.Background(), challenge); !errors.Is(err, ErrInvalidAnswer) {
		t.Fatalf("multiline error = %v", err)
	}

	secretPath := "definitely-secret-command-name-that-does-not-exist"
	failing := CommandSolver{Path: secretPath, Args: []string{"--token=secret"}, Score: 1}
	_, err := failing.Solve(context.Background(), challenge)
	if !errors.Is(err, ErrCommandFailed) || strings.Contains(err.Error(), secretPath) || strings.Contains(err.Error(), "token") {
		t.Fatalf("execution error not safely redacted: %v", err)
	}
}

func TestCommandSolverRejectsAccuracyBelowNamedMinimum(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "must-not-run.txt")
	t.Setenv("GO_WANT_CAPTCHA_HELPER", "1")
	t.Setenv("CAPTCHA_HELPER_OUTPUT", "123\n")
	t.Setenv("CAPTCHA_HELPER_MARKER", marker)
	solver := CommandSolver{
		Path:  os.Args[0],
		Args:  []string{"-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder},
		Score: MinimumCommandExactStringAccuracy - 0.001,
	}
	result, err := solver.Solve(context.Background(), Challenge{
		Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 3, 3, "0123456789"),
	})
	if result != (Result{}) || !errors.Is(err, tci.ErrLowConfidence) || !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("Solve() = %+v, %v", result, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("below-minimum recognizer executed: %v", err)
	}
}

func TestCommandSolverFailsClosedWhenCleanupFails(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "cleanup-image-path.txt")
	t.Setenv("GO_WANT_CAPTCHA_HELPER", "1")
	t.Setenv("CAPTCHA_HELPER_OUTPUT", "0\n")
	t.Setenv("CAPTCHA_HELPER_MARKER", marker)
	originalCleanup := removeCommandTempDir
	removeCommandTempDir = func(string) error { return errors.New("secret cleanup detail") }
	defer func() { removeCommandTempDir = originalCleanup }()

	solver := NewCommandSolverWithScore(os.Args[0], 1, "-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder)
	result, err := solver.Solve(context.Background(), Challenge{
		Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 1, 1, "0"),
	})
	if result != (Result{}) || !errors.Is(err, ErrCommandFailed) || !errors.Is(err, errCommandCleanup) ||
		strings.Contains(err.Error(), "secret cleanup detail") {
		t.Fatalf("cleanup-failure Solve() = %+v, %v", result, err)
	}
	usedPath, readErr := os.ReadFile(marker)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if cleanupErr := os.RemoveAll(filepath.Dir(string(usedPath))); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
}

func TestCommandSolverCleansUpAfterFailure(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "failed-image-path.txt")
	t.Setenv("GO_WANT_CAPTCHA_HELPER", "1")
	t.Setenv("CAPTCHA_HELPER_MARKER", marker)
	t.Setenv("CAPTCHA_HELPER_FAIL", "1")
	solver := CommandSolver{Path: os.Args[0], Args: []string{"-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder}, Score: 1}
	_, err := solver.Solve(context.Background(), Challenge{
		Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 1, 1, "0"),
	})
	if !errors.Is(err, ErrCommandFailed) {
		t.Fatalf("failure error = %v", err)
	}
	usedPathBytes, readErr := os.ReadFile(marker)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if _, statErr := os.Stat(string(usedPathBytes)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("temporary image survived command failure: %v", statErr)
	}
}

func TestCommandSolverRequiresExplicitConfidenceAndBoundsRuntime(t *testing.T) {
	challenge := Challenge{Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 1, 1, "0")}
	missingScore := NewCommandSolver(os.Args[0], "-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder)
	if _, err := missingScore.Solve(context.Background(), challenge); !errors.Is(err, tci.ErrLowConfidence) || !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("missing-score error = %v", err)
	}

	t.Setenv("GO_WANT_CAPTCHA_HELPER", "1")
	t.Setenv("CAPTCHA_HELPER_OUTPUT", "0\n")
	t.Setenv("CAPTCHA_HELPER_DELAY_MS", "200")
	timed := NewCommandSolverWithScore(os.Args[0], 1, "-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder)
	timed.Timeout = 20 * time.Millisecond
	started := time.Now()
	_, err := timed.Solve(context.Background(), challenge)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second {
		t.Fatalf("timeout error = %v after %v", err, time.Since(started))
	}
}

func TestCommandSolverRejectsNilContextAndNonFiniteScore(t *testing.T) {
	challenge := Challenge{Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 1, 1, "0")}
	solver := NewCommandSolverWithScore(os.Args[0], 1, "-test.run=^TestCommandSolverHelperProcess$", "--", ImagePlaceholder)
	//lint:ignore SA1012 deliberate nil-context API regression
	if _, err := solver.Solve(nil, challenge); !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("nil-context error = %v", err)
	}
	solver.Score = math.NaN()
	if _, err := solver.Solve(context.Background(), challenge); !errors.Is(err, tci.ErrLowConfidence) || !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("NaN-score error = %v", err)
	}
}

func TestCommandSolverPreflightsBeforeImageDecode(t *testing.T) {
	challenge := Challenge{Image: []byte("not an image"), Profile: testProfile(2, 2, 1, 1, "0")}
	if _, err := (CommandSolver{Score: 1}).Solve(context.Background(), challenge); !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("missing-path error = %v", err)
	}
	if _, err := (CommandSolver{Path: os.Args[0], Score: math.NaN()}).Solve(context.Background(), challenge); !errors.Is(err, tci.ErrLowConfidence) || !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("invalid-score error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (CommandSolver{Path: os.Args[0], Score: 1}).Solve(ctx, challenge); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled-context error = %v", err)
	}
}

func TestCommandOutputBufferIsStrictlyBounded(t *testing.T) {
	var output limitedBuffer
	written, err := output.Write(make([]byte, maxCommandOutput+1))
	if written != maxCommandOutput || !errors.Is(err, errCommandOutputLimit) || !output.exceeded || output.Len() != maxCommandOutput {
		t.Fatalf("limitedBuffer.Write() = %d, %v; exceeded=%v len=%d", written, err, output.exceeded, output.Len())
	}
}

func TestCommandSolverHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_CAPTCHA_HELPER") != "1" {
		return
	}
	separator := -1
	for index, argument := range os.Args {
		if argument == "--" {
			separator = index
			break
		}
	}
	if separator < 0 || separator+1 >= len(os.Args) {
		os.Exit(10)
	}
	imagePath := os.Args[separator+1]
	info, err := os.Stat(imagePath)
	if err != nil {
		os.Exit(11)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		os.Exit(12)
	}
	if directoryInfo, err := os.Stat(filepath.Dir(imagePath)); err != nil ||
		(runtime.GOOS != "windows" && directoryInfo.Mode().Perm() != 0o700) {
		os.Exit(15)
	}
	if marker := os.Getenv("CAPTCHA_HELPER_MARKER"); marker != "" {
		if err := os.WriteFile(marker, []byte(imagePath), 0o600); err != nil {
			os.Exit(13)
		}
	}
	if os.Getenv("CAPTCHA_HELPER_FAIL") == "1" {
		os.Exit(14)
	}
	if delay, _ := strconv.Atoi(os.Getenv("CAPTCHA_HELPER_DELAY_MS")); delay > 0 {
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
	fmt.Fprint(os.Stdout, os.Getenv("CAPTCHA_HELPER_OUTPUT"))
	os.Exit(0)
}

func solidImage(width, height int) image.Image {
	result := image.NewNRGBA(image.Rect(0, 0, width, height))
	fill(result, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
	return result
}
