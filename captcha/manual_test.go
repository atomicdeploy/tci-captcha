package captcha

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	tci "github.com/atomicdeploy/tci-captcha"
)

func TestManualSolverCopiesAndNormalizes(t *testing.T) {
	imageBytes := encodePNG(t, solidImage(2, 2))
	original := append([]byte(nil), imageBytes...)
	solver := ManualSolver{Callback: func(_ context.Context, challenge Challenge) (string, error) {
		if challenge.Profile.Name != "test" || challenge.ProfileName != "test" {
			t.Fatalf("callback challenge profile = %+v / %q", challenge.Profile, challenge.ProfileName)
		}
		challenge.Image[0] ^= 0xff
		return "۱۲٣", nil
	}}
	result, err := solver.Solve(context.Background(), Challenge{
		Image: imageBytes, Profile: testProfile(2, 2, 3, 3, "0123456789"), ContentType: "image/png",
	})
	if err != nil || result.Text != "123" || result.Score != 1 || result.Method != "manual" {
		t.Fatalf("Solve() = %+v, %v", result, err)
	}
	if string(imageBytes) != string(original) {
		t.Fatal("callback mutated caller's image")
	}
}

func TestManualSolverContainsPanicAndRespectsConfidence(t *testing.T) {
	challenge := Challenge{Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 1, 1, "0")}
	secret := "do-not-leak"
	panicking := ManualSolver{Callback: func(context.Context, Challenge) (string, error) { panic(secret) }}
	_, err := panicking.Solve(context.Background(), challenge)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("panic error was absent or leaked panic value: %v", err)
	}

	low := ManualSolver{Score: .5, Callback: func(context.Context, Challenge) (string, error) { return "0", nil }}
	result, err := low.Solve(context.Background(), challenge)
	if result.Text != "0" || !errors.Is(err, tci.ErrLowConfidence) {
		t.Fatalf("low confidence Solve() = %+v, %v", result, err)
	}
}

func TestManualSolverChecksContextBeforeCallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	solver := ManualSolver{Callback: func(context.Context, Challenge) (string, error) {
		called = true
		return "0", nil
	}}
	_, err := solver.Solve(ctx, Challenge{Image: []byte("not an image"), Profile: testProfile(2, 2, 1, 1, "0")})
	if !errors.Is(err, context.Canceled) || called {
		t.Fatalf("Solve() error = %v, called = %v", err, called)
	}
}

func TestManualSolverRejectsNilContextAndNonFiniteScoreBeforeCallback(t *testing.T) {
	called := false
	solver := ManualSolver{Callback: func(context.Context, Challenge) (string, error) {
		called = true
		return "0", nil
	}}
	challenge := Challenge{Image: encodePNG(t, solidImage(2, 2)), Profile: testProfile(2, 2, 1, 1, "0")}
	//lint:ignore SA1012 deliberate nil-context API regression
	if _, err := solver.Solve(nil, challenge); !errors.Is(err, ErrInvalidContext) || called {
		t.Fatalf("nil-context Solve() = %v, called=%v", err, called)
	}
	solver.Score = math.Inf(1)
	if _, err := solver.Solve(context.Background(), challenge); !errors.Is(err, ErrInvalidAnswer) || called {
		t.Fatalf("infinite-score Solve() = %v, called=%v", err, called)
	}
}
