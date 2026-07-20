package captcha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
)

const (
	// ImagePlaceholder may appear anywhere in a CommandSolver argument. It is
	// replaced directly (without shell expansion) by the temporary image path.
	ImagePlaceholder = "{image}"
	maxCommandOutput = 4096
	// DefaultCommandTimeout bounds external solvers whose callers do not
	// provide a shorter deadline.
	DefaultCommandTimeout = 15 * time.Second
	// MinimumCommandExactAccuracy is the minimum held-out, portal-specific
	// exact-string accuracy accepted for an external recognizer.
	MinimumCommandExactAccuracy = 0.995
	// MinimumCommandExactStringAccuracy is retained as a compatibility alias.
	MinimumCommandExactStringAccuracy = MinimumCommandExactAccuracy
)

var (
	errCommandOutputLimit = errors.New("captcha command output limit exceeded")
	errCommandCleanup     = errors.New("captcha command temporary data cleanup failed")
	removeCommandTempDir  = cleanupCommandTempDir
)

// CommandSolver invokes an explicitly configured executable without a shell.
// If Args contains no ImagePlaceholder, the image path is appended as the last
// argument. Standard output must contain exactly one answer line; standard
// error is discarded so potentially sensitive tool diagnostics cannot leak.
type CommandSolver struct {
	Path string
	Args []string
	// Timeout defaults to DefaultCommandTimeout. Negative values are invalid.
	Timeout time.Duration
	// Score is held-out exact-string accuracy for this portal/profile. It must
	// be finite and in [MinimumCommandExactAccuracy,1].
	Score      float64
	WorkingDir string
}

// NewCommandSolver creates a direct executable adapter that initially
// abstains. Callers must explicitly set Score or use
// NewCommandSolverWithScore; external output is never implicitly promoted to
// perfect confidence. Arguments are copied.
func NewCommandSolver(path string, args ...string) *CommandSolver {
	return &CommandSolver{Path: path, Args: append([]string(nil), args...)}
}

// NewCommandSolverWithScore creates a direct executable adapter with an
// explicit held-out exact-string accuracy.
func NewCommandSolverWithScore(path string, score float64, args ...string) *CommandSolver {
	return &CommandSolver{Path: path, Args: append([]string(nil), args...), Score: score}
}

// Solve writes a mode-0600 image inside a private temporary directory, invokes
// Path directly, validates its answer, and verifies cleanup on every return.
func (solver CommandSolver) Solve(ctx context.Context, challenge Challenge) (result Result, err error) {
	if ctx == nil {
		return Result{}, ErrInvalidContext
	}
	profile, err := resolveProfile(challenge)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(solver.Path) == "" || strings.IndexByte(solver.Path, 0) >= 0 {
		return Result{}, ErrSolverUnavailable
	}
	if solver.Timeout < 0 {
		return Result{}, fmt.Errorf("%w: timeout is negative", ErrSolverUnavailable)
	}
	if solver.Score < MinimumCommandExactAccuracy || solver.Score > 1 || math.IsNaN(solver.Score) || math.IsInf(solver.Score, 0) {
		return Result{}, errors.Join(tci.ErrLowConfidence, ErrSolverUnavailable)
	}
	_, format, err := DecodeImage(challenge)
	if err != nil {
		return Result{}, err
	}

	extension := map[string]string{"gif": ".gif", "jpeg": ".jpg", "png": ".png"}[format]
	directory, err := os.MkdirTemp("", "tci-captcha-*")
	if err != nil {
		return Result{}, fmt.Errorf("%w: temporary directory could not be created", ErrCommandFailed)
	}
	defer func() {
		if cleanupErr := removeCommandTempDir(directory); cleanupErr != nil {
			result = Result{}
			err = errors.Join(err, ErrCommandFailed, errCommandCleanup)
		}
	}()
	if err := os.Chmod(directory, 0o700); err != nil {
		return Result{}, fmt.Errorf("%w: temporary directory permissions could not be set", ErrCommandFailed)
	}
	path := filepath.Join(directory, "challenge"+extension)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Result{}, fmt.Errorf("%w: temporary image could not be created", ErrCommandFailed)
	}
	if _, err := file.Write(challenge.Image); err != nil {
		_ = file.Close()
		return Result{}, fmt.Errorf("%w: temporary image could not be written", ErrCommandFailed)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return Result{}, fmt.Errorf("%w: temporary image could not be finalized", ErrCommandFailed)
	}
	if err := file.Close(); err != nil {
		return Result{}, fmt.Errorf("%w: temporary image could not be finalized", ErrCommandFailed)
	}

	timeout := solver.Timeout
	if timeout == 0 {
		timeout = DefaultCommandTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := make([]string, len(solver.Args))
	foundPlaceholder := false
	for i, arg := range solver.Args {
		if strings.Contains(arg, ImagePlaceholder) {
			foundPlaceholder = true
			arg = strings.ReplaceAll(arg, ImagePlaceholder, path)
		}
		args[i] = arg
	}
	if !foundPlaceholder {
		args = append(args, path)
	}

	command := exec.CommandContext(runCtx, solver.Path, args...)
	command.Dir = solver.WorkingDir
	var output limitedBuffer
	command.Stdout = &output
	command.Stderr = io.Discard
	command.Stdin = nil
	if err := command.Run(); err != nil {
		if runErr := runCtx.Err(); runErr != nil {
			return Result{}, errors.Join(ErrCommandFailed, runErr)
		}
		return Result{}, ErrCommandFailed
	}
	if output.exceeded {
		return Result{}, fmt.Errorf("%w: output limit exceeded", ErrCommandFailed)
	}
	answer, err := parseOneLineOutput(output.Bytes(), profile)
	if err != nil {
		return Result{}, err
	}
	return acceptedResult(Result{Text: answer, Score: solver.Score, Method: "command"}, profile)
}

type limitedBuffer struct {
	bytes.Buffer
	exceeded bool
}

func (buffer *limitedBuffer) Write(value []byte) (int, error) {
	remaining := maxCommandOutput - buffer.Len()
	if remaining <= 0 {
		buffer.exceeded = true
		return 0, errCommandOutputLimit
	}
	if len(value) > remaining {
		buffer.exceeded = true
		written, _ := buffer.Buffer.Write(value[:remaining])
		return written, errCommandOutputLimit
	}
	return buffer.Buffer.Write(value)
}

func cleanupCommandTempDir(path string) error {
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return errors.New("temporary directory still exists")
		}
		return err
	}
	return nil
}
