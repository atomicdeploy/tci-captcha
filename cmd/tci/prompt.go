package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"github.com/atomicdeploy/tci-captcha/dataset"
	"golang.org/x/term"
)

const maximumInteractiveInput = 4 << 10

type promptUI interface {
	Interactive() bool
	ReadLine(string) (string, error)
	ReadSecret(string) ([]byte, error)
}

type consoleUI struct {
	input  *os.File
	output io.Writer
	reader *bufio.Reader
}

func newConsoleUI(input *os.File, output io.Writer) *consoleUI {
	return &consoleUI{input: input, output: output, reader: bufio.NewReader(input)}
}

func (ui *consoleUI) Interactive() bool {
	return ui != nil && ui.input != nil && term.IsTerminal(int(ui.input.Fd()))
}

func (ui *consoleUI) ReadLine(label string) (string, error) {
	if !ui.Interactive() {
		return "", errInteractiveRequired
	}
	if _, err := fmt.Fprint(ui.output, label); err != nil {
		return "", err
	}
	line, err := ui.reader.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if len(line) > maximumInteractiveInput {
		return "", errors.New("interactive input exceeds the safe limit")
	}
	return line, nil
}

func (ui *consoleUI) ReadSecret(label string) ([]byte, error) {
	if !ui.Interactive() {
		return nil, errInteractiveRequired
	}
	if ui.reader.Buffered() != 0 {
		return nil, errors.New("unexpected buffered terminal input")
	}
	if _, err := fmt.Fprint(ui.output, label); err != nil {
		return nil, err
	}
	secret, err := term.ReadPassword(int(ui.input.Fd()))
	fmt.Fprintln(ui.output)
	if err != nil {
		return nil, err
	}
	if len(secret) > maximumInteractiveInput {
		clear(secret)
		return nil, errors.New("password exceeds the safe limit")
	}
	return secret, nil
}

func newManualCaptchaSolver(ui promptUI, output io.Writer, openImage func(string) error, capture *manualDatasetCapture) captcha.Solver {
	return captcha.NewManualSolver(func(ctx context.Context, challenge captcha.Challenge) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		path, cleanup, err := writeTemporaryCaptcha(challenge)
		if err != nil {
			return "", err
		}
		cleaned := false
		defer func() {
			if !cleaned {
				_ = cleanup()
			}
		}()

		fmt.Fprintf(output, "CAPTCHA image: %s\n", terminalSafe(path))
		if openImage == nil || openImage(path) != nil {
			fmt.Fprintln(output, "Open that temporary image in an image viewer.")
		} else {
			fmt.Fprintln(output, "The CAPTCHA was opened in the default image viewer.")
		}
		rawAnswer, err := ui.ReadLine("CAPTCHA text: ")
		if err != nil {
			return "", err
		}
		answer, err := captcha.ValidateAnswer(rawAnswer, challenge.Profile)
		if err != nil {
			return "", err
		}
		// Keep the human-observed case in an opted-in dataset so field labels can
		// establish whether FTTH is actually case-sensitive. The portal still
		// receives the profile-canonical answer. ValidateAnswer above rejects
		// embedded whitespace and controls; trim only the harmless terminal
		// padding that it intentionally ignores.
		rawLabel := strings.TrimSpace(rawAnswer)
		// Never submit an answer while its CAPTCHA remains in the global
		// temporary area. On Windows, ask the user to close a viewer that keeps
		// the image locked and retry with a fresh challenge.
		if err := cleanup(); err != nil {
			return "", errors.New("could not remove temporary CAPTCHA file; close the image viewer and try again")
		}
		cleaned = true
		if capture != nil {
			capture.Stage(challenge, rawLabel)
			fmt.Fprintln(output, "The label is staged in memory and will be saved only if login succeeds.")
		}
		return answer, nil
	})
}

type manualDatasetCapture struct {
	store   *dataset.Store
	mu      sync.Mutex
	pending *pendingManualLabel
}

type pendingManualLabel struct {
	site       tci.Site
	image      []byte
	label      []byte
	capturedAt time.Time
}

func newManualDatasetCapture(store *dataset.Store) *manualDatasetCapture {
	return &manualDatasetCapture{store: store}
}

func (capture *manualDatasetCapture) Root() string {
	if capture == nil || capture.store == nil {
		return ""
	}
	return capture.store.Root()
}

func (capture *manualDatasetCapture) Stage(challenge captcha.Challenge, answer string) {
	if capture == nil {
		return
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	clearPendingLabel(capture.pending)
	capture.pending = &pendingManualLabel{
		site:       challenge.Site,
		image:      append([]byte(nil), challenge.Image...),
		label:      append([]byte(nil), answer...),
		capturedAt: time.Now().UTC(),
	}
}

func (capture *manualDatasetCapture) Commit() error {
	if capture == nil || capture.store == nil {
		return nil
	}
	capture.mu.Lock()
	pending := capture.pending
	capture.pending = nil
	capture.mu.Unlock()
	if pending == nil {
		return errors.New("manual solver produced no CAPTCHA label")
	}
	defer clearPendingLabel(pending)
	image, err := capture.store.AddImage(pending.site, bytes.NewReader(pending.image), pending.capturedAt)
	if err != nil {
		return fmt.Errorf("store CAPTCHA image: %w", err)
	}
	if _, err := capture.store.Label(image, string(pending.label), "tci-cli-manual", time.Now().UTC()); err != nil {
		return fmt.Errorf("store CAPTCHA label: %w", err)
	}
	return nil
}

func (capture *manualDatasetCapture) Discard() {
	if capture == nil {
		return
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	clearPendingLabel(capture.pending)
	capture.pending = nil
}

func clearPendingLabel(pending *pendingManualLabel) {
	if pending == nil {
		return
	}
	clear(pending.image)
	clear(pending.label)
	pending.image = nil
	pending.label = nil
}

func writeTemporaryCaptcha(challenge captcha.Challenge) (string, func() error, error) {
	extension := captchaExtension(challenge.ContentType)
	directory, err := os.MkdirTemp("", "tci-captcha-*")
	if err != nil {
		return "", func() error { return nil }, errors.New("could not create temporary CAPTCHA directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		_ = os.Remove(directory)
		return "", func() error { return nil }, errors.New("could not secure temporary CAPTCHA directory")
	}
	path := filepath.Join(directory, "challenge"+extension)
	cleanup := func() error {
		fileErr := os.Remove(path)
		if fileErr != nil && !errors.Is(fileErr, os.ErrNotExist) {
			return fileErr
		}
		return os.Remove(directory)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.Remove(directory)
		return "", func() error { return nil }, errors.New("could not create temporary CAPTCHA file")
	}
	fail := func() (string, func() error, error) {
		_ = file.Close()
		_ = cleanup()
		return "", func() error { return nil }, errors.New("could not write temporary CAPTCHA file")
	}
	if err := file.Chmod(0o600); err != nil {
		return fail()
	}
	if _, err := file.Write(challenge.Image); err != nil {
		return fail()
	}
	if err := file.Close(); err != nil {
		_ = cleanup()
		return "", func() error { return nil }, errors.New("could not finalize temporary CAPTCHA file")
	}
	return path, cleanup, nil
}

func captchaExtension(contentType string) string {
	mediaType, _, _ := mime.ParseMediaType(contentType)
	switch strings.ToLower(mediaType) {
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	default:
		return ".png"
	}
}

func openImageWithDesktop(path string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		command = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", path)
	case "darwin":
		command = exec.Command("open", path)
	case "linux":
		command = exec.Command("xdg-open", path)
	default:
		return errors.New("automatic image opening is unsupported on this platform")
	}
	command.Stdin = nil
	command.Stdout = nil
	command.Stderr = nil
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}
