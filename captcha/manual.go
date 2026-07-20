package captcha

import (
	"context"
	"fmt"
	"math"
)

// ManualCallback asks a trusted caller (normally a UI prompt) to read a
// challenge. The callback receives its own copy of Image so it cannot mutate
// the caller's buffer.
type ManualCallback func(context.Context, Challenge) (string, error)

// ManualSolver safely adapts a human-input callback to Solver. Panics are
// contained and converted to an error without exposing the panic value.
// Score defaults to 1, which denotes a deliberate human transcription.
type ManualSolver struct {
	Callback ManualCallback
	Score    float64
}

// NewManualSolver creates a human callback solver with the default score of 1.
func NewManualSolver(callback ManualCallback) *ManualSolver {
	return &ManualSolver{Callback: callback}
}

// Solve validates the untrusted image before invoking Callback and validates
// the returned answer afterward.
func (solver ManualSolver) Solve(ctx context.Context, challenge Challenge) (result Result, err error) {
	if ctx == nil {
		return Result{}, ErrInvalidContext
	}
	score := solver.Score
	if score == 0 {
		score = 1
	}
	if score < 0 || score > 1 || math.IsNaN(score) || math.IsInf(score, 0) {
		return Result{}, ErrInvalidAnswer
	}
	profile, err := resolveProfile(challenge)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if solver.Callback == nil {
		return Result{}, ErrSolverUnavailable
	}
	if _, _, err := DecodeImage(challenge); err != nil {
		return Result{}, err
	}

	callbackChallenge := challenge
	callbackChallenge.Profile = profile
	callbackChallenge.ProfileName = profile.Name
	callbackChallenge.Image = append([]byte(nil), challenge.Image...)

	defer func() {
		if recover() != nil {
			result = Result{}
			err = fmt.Errorf("captcha: manual callback panicked")
		}
	}()
	answer, err := solver.Callback(ctx, callbackChallenge)
	if err != nil {
		return Result{}, fmt.Errorf("captcha: manual callback: %w", err)
	}
	return acceptedResult(Result{Text: answer, Score: score, Method: "manual"}, profile)
}
