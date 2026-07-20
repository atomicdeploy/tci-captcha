package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"github.com/atomicdeploy/tci-captcha/dataset"
	"github.com/atomicdeploy/tci-captcha/ftth"
	"github.com/atomicdeploy/tci-captcha/legacy"
)

const defaultCaptchaCommandTimeout = 30 * time.Second

var (
	errInteractiveRequired  = errors.New("an interactive terminal is required for credentials and confirmations")
	errConfirmationMismatch = errors.New("confirmation digest did not match; no order was submitted")
	errUsage                = errors.New("invalid command usage")
)

type portalFactory func(tci.Site, captcha.Profile, captcha.Solver) (tci.Portal, error)

type dependencies struct {
	newPortal portalFactory
	openImage func(string) error
}

func defaultDependencies() dependencies {
	return dependencies{
		newPortal: func(site tci.Site, profile captcha.Profile, solver captcha.Solver) (tci.Portal, error) {
			switch site {
			case tci.SiteInternet:
				client, err := legacy.New(solver, legacy.WithCaptchaProfile(profile))
				if err != nil {
					return nil, err
				}
				return client, nil
			case tci.SiteFTTH:
				client, err := ftth.New(solver, ftth.WithCaptchaProfile(profile))
				if err != nil {
					return nil, err
				}
				return client, nil
			default:
				return nil, fmt.Errorf("unsupported site %q", site)
			}
		},
		openImage: openImageWithDesktop,
	}
}

type commandOptions struct {
	site              tci.Site
	captchaModel      string
	captchaEvaluation string
	captchaCommand    string
	captchaArgs       stringList
	captchaScore      float64
	captchaTimeout    time.Duration
	datasetDir        string
}

type stringList []string

func (values *stringList) String() string {
	return strings.Join(*values, ",")
}

func (values *stringList) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func execute(ctx context.Context, args []string, ui promptUI, stdout, stderr io.Writer, deps dependencies) error {
	if ctx == nil {
		return errors.New("context is nil")
	}
	if len(args) == 0 {
		writeGlobalUsage(stderr)
		return errUsage
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		writeGlobalUsage(stdout)
		return flag.ErrHelp
	}
	command := args[0]
	switch command {
	case "usage", "addons", "order":
	default:
		writeGlobalUsage(stderr)
		return fmt.Errorf("%w: unknown command", errUsage)
	}

	options, err := parseCommandOptions(command, args[1:], stderr)
	if err != nil {
		return err
	}
	if ui == nil || !ui.Interactive() {
		return errInteractiveRequired
	}
	if deps.newPortal == nil {
		return errors.New("portal factory is unavailable")
	}

	solver, profile, manualCapture, err := configuredSolver(options, ui, stdout, deps.openImage)
	if err != nil {
		return err
	}
	if manualCapture != nil {
		defer manualCapture.Discard()
	}
	portal, err := deps.newPortal(options.site, profile, solver)
	if err != nil {
		return fmt.Errorf("initialize %s client: %w", options.site, err)
	}
	if err := interactiveLogin(ctx, portal, ui); err != nil {
		return err
	}
	if manualCapture != nil {
		if err := manualCapture.Commit(); err != nil {
			return fmt.Errorf("save authenticated CAPTCHA label: %w", err)
		}
		fmt.Fprintf(stdout, "Saved the authenticated full-image CAPTCHA label under %s.\n", terminalSafe(manualCapture.Root()))
	}
	fmt.Fprintln(stdout, "Authenticated.")

	switch command {
	case "usage":
		return runUsage(ctx, portal, stdout)
	case "addons":
		return runAddons(ctx, portal, stdout)
	case "order":
		return runOrder(ctx, portal, ui, stdout)
	default:
		panic("unreachable command")
	}
}

func parseCommandOptions(command string, args []string, stderr io.Writer) (commandOptions, error) {
	set := flag.NewFlagSet("tci "+command, flag.ContinueOnError)
	set.SetOutput(stderr)
	set.Usage = func() { writeCommandUsage(stderr, command) }
	siteValue := set.String("site", "", "portal: internet or myftth (required)")
	captchaModel := set.String("captcha-model", "", "validated CAPTCHA model JSON file")
	captchaEvaluation := set.String("captcha-evaluation", "", "matching holdout evaluation JSON file (defaults to <model>.evaluation.json)")
	captchaCommand := set.String("captcha-command", "", "direct CAPTCHA solver executable (no shell)")
	captchaScore := set.Float64("captcha-score", -1, "caller-asserted held-out exact accuracy in [0.995,1] (required with --captcha-command)")
	captchaTimeout := set.Duration("captcha-timeout", defaultCaptchaCommandTimeout, "CAPTCHA command timeout")
	datasetDir := set.String("dataset-dir", "", "opt-in directory for manually labeled CAPTCHA images")
	var captchaArgs stringList
	set.Var(&captchaArgs, "captcha-arg", "argument passed directly to the CAPTCHA command; repeat as needed")
	if err := set.Parse(args); err != nil {
		return commandOptions{}, err
	}
	if set.NArg() != 0 {
		set.Usage()
		return commandOptions{}, fmt.Errorf("%w: unexpected positional argument", errUsage)
	}
	scoreSet := false
	timeoutSet := false
	modelSet := false
	evaluationSet := false
	set.Visit(func(parsedFlag *flag.Flag) {
		switch parsedFlag.Name {
		case "captcha-model":
			modelSet = true
		case "captcha-evaluation":
			evaluationSet = true
		case "captcha-score":
			scoreSet = true
		case "captcha-timeout":
			timeoutSet = true
		}
	})

	var site tci.Site
	switch strings.ToLower(strings.TrimSpace(*siteValue)) {
	case string(tci.SiteInternet):
		site = tci.SiteInternet
	case string(tci.SiteFTTH):
		site = tci.SiteFTTH
	default:
		set.Usage()
		return commandOptions{}, fmt.Errorf("%w: --site must be internet or myftth", errUsage)
	}
	commandPath := strings.TrimSpace(*captchaCommand)
	modelPath := strings.TrimSpace(*captchaModel)
	evaluationPath := strings.TrimSpace(*captchaEvaluation)
	datasetPath := strings.TrimSpace(*datasetDir)
	if modelSet && modelPath == "" {
		return commandOptions{}, fmt.Errorf("%w: --captcha-model requires a non-empty file path", errUsage)
	}
	if evaluationSet && evaluationPath == "" {
		return commandOptions{}, fmt.Errorf("%w: --captcha-evaluation requires a non-empty file path", errUsage)
	}
	if evaluationPath != "" && modelPath == "" {
		return commandOptions{}, fmt.Errorf("%w: --captcha-evaluation requires --captcha-model", errUsage)
	}
	if modelPath != "" {
		switch {
		case commandPath != "":
			return commandOptions{}, fmt.Errorf("%w: --captcha-model and --captcha-command are mutually exclusive", errUsage)
		case len(captchaArgs) != 0:
			return commandOptions{}, fmt.Errorf("%w: --captcha-arg cannot be used with --captcha-model", errUsage)
		case scoreSet:
			return commandOptions{}, fmt.Errorf("%w: --captcha-score cannot be used with --captcha-model", errUsage)
		case timeoutSet:
			return commandOptions{}, fmt.Errorf("%w: --captcha-timeout cannot be used with --captcha-model", errUsage)
		case datasetPath != "":
			return commandOptions{}, fmt.Errorf("%w: --dataset-dir cannot be used with --captcha-model", errUsage)
		}
		if evaluationPath == "" {
			evaluationPath = modelPath + ".evaluation.json"
		}
	}
	if commandPath == "" && len(captchaArgs) != 0 {
		return commandOptions{}, fmt.Errorf("%w: --captcha-arg requires --captcha-command", errUsage)
	}
	if commandPath == "" && scoreSet {
		return commandOptions{}, fmt.Errorf("%w: --captcha-score requires --captcha-command", errUsage)
	}
	if commandPath == "" && timeoutSet {
		return commandOptions{}, fmt.Errorf("%w: --captcha-timeout requires --captcha-command", errUsage)
	}
	if commandPath != "" && (!scoreSet || *captchaScore < captcha.MinimumCommandExactAccuracy || *captchaScore > 1 || math.IsNaN(*captchaScore) || math.IsInf(*captchaScore, 0)) {
		return commandOptions{}, fmt.Errorf("%w: --captcha-score in [%.3f,1] is required with --captcha-command", errUsage, captcha.MinimumCommandExactAccuracy)
	}
	if commandPath != "" && *captchaTimeout <= 0 {
		return commandOptions{}, fmt.Errorf("%w: --captcha-timeout must be positive", errUsage)
	}
	if commandPath != "" && datasetPath != "" {
		return commandOptions{}, fmt.Errorf("%w: --dataset-dir is available only in manual CAPTCHA mode", errUsage)
	}
	return commandOptions{
		site:              site,
		captchaModel:      modelPath,
		captchaEvaluation: evaluationPath,
		captchaCommand:    commandPath,
		captchaArgs:       captchaArgs,
		captchaScore:      *captchaScore,
		captchaTimeout:    *captchaTimeout,
		datasetDir:        datasetPath,
	}, nil
}

func configuredSolver(options commandOptions, ui promptUI, stdout io.Writer, openImage func(string) error) (captcha.Solver, captcha.Profile, *manualDatasetCapture, error) {
	if options.captchaModel != "" {
		file, err := os.Open(options.captchaModel)
		if err != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("open CAPTCHA model: %w", err)
		}
		model, loadErr := captcha.LoadModelJSONReader(file)
		closeErr := file.Close()
		if loadErr != nil {
			if closeErr != nil {
				loadErr = errors.Join(loadErr, closeErr)
			}
			return nil, captcha.Profile{}, nil, fmt.Errorf("load CAPTCHA model: %w", loadErr)
		}
		if closeErr != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("close CAPTCHA model: %w", closeErr)
		}
		evaluationPath := options.captchaEvaluation
		if evaluationPath == "" {
			evaluationPath = options.captchaModel + ".evaluation.json"
		}
		evaluationFile, err := os.Open(evaluationPath)
		if err != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("open CAPTCHA evaluation report: %w", err)
		}
		report, loadErr := dataset.LoadEvaluationJSONReader(evaluationFile)
		closeErr = evaluationFile.Close()
		if loadErr != nil {
			if closeErr != nil {
				loadErr = errors.Join(loadErr, closeErr)
			}
			return nil, captcha.Profile{}, nil, fmt.Errorf("load CAPTCHA evaluation report: %w", loadErr)
		}
		if closeErr != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("close CAPTCHA evaluation report: %w", closeErr)
		}
		if err := dataset.ValidateModelEvaluationBundle(model, report); err != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("validate CAPTCHA model bundle: %w", err)
		}
		expected, err := profileForSite(options.site)
		if err != nil {
			return nil, captcha.Profile{}, nil, err
		}
		if model.Profile.Name != expected.Name || report.Site != options.site {
			return nil, captcha.Profile{}, nil, fmt.Errorf("CAPTCHA model profile %q does not belong to site %s", model.Profile.Name, options.site)
		}
		solver, err := captcha.NewModelSolver(model)
		if err != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("initialize CAPTCHA model: %w", err)
		}
		return solver, model.Profile, nil, nil
	}
	profile, err := profileForSite(options.site)
	if err != nil {
		return nil, captcha.Profile{}, nil, err
	}
	if options.captchaCommand != "" {
		solver := captcha.NewCommandSolverWithScore(options.captchaCommand, options.captchaScore, options.captchaArgs...)
		solver.Timeout = options.captchaTimeout
		return solver, profile, nil, nil
	}
	var store *dataset.Store
	if options.datasetDir != "" {
		var err error
		store, err = dataset.New(options.datasetDir)
		if err != nil {
			return nil, captcha.Profile{}, nil, fmt.Errorf("initialize CAPTCHA dataset: %w", err)
		}
	}
	var capture *manualDatasetCapture
	if store != nil {
		capture = newManualDatasetCapture(store)
	}
	return newManualCaptchaSolver(ui, stdout, openImage, capture), profile, capture, nil
}

func profileForSite(site tci.Site) (captcha.Profile, error) {
	switch site {
	case tci.SiteInternet:
		return captcha.LegacyProfile(), nil
	case tci.SiteFTTH:
		return captcha.FTTHProfile(), nil
	default:
		return captcha.Profile{}, fmt.Errorf("unsupported site %q", site)
	}
}

func interactiveLogin(ctx context.Context, portal tci.Portal, ui promptUI) error {
	username, err := ui.ReadLine("Username: ")
	if err != nil {
		return fmt.Errorf("read username: %w", err)
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username must not be empty")
	}
	password, err := ui.ReadSecret("Password: ")
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	defer clear(password)
	if len(password) == 0 {
		return errors.New("password must not be empty")
	}
	credentials := tci.Credentials{Username: username, Password: string(password)}
	err = portal.Login(ctx, credentials)
	credentials.Password = ""
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	return nil
}

func runUsage(ctx context.Context, portal tci.Portal, output io.Writer) error {
	usage, err := portal.Usage(ctx)
	if err != nil {
		return fmt.Errorf("read usage: %w", err)
	}
	fmt.Fprintf(output, "Site: %s\n", terminalSafe(string(usage.Site)))
	fmt.Fprintf(output, "Remaining traffic: %s\n", terminalSafe(usage.Display))
	if usage.BytesKnown {
		fmt.Fprintf(output, "Bytes: %d\n", usage.Bytes)
	}
	fmt.Fprintf(output, "Observed: %s\n", usage.ObservedAt.Format(time.RFC3339))
	return nil
}

func runAddons(ctx context.Context, portal tci.Portal, output io.Writer) error {
	addons, err := portal.ListAddons(ctx)
	if err != nil {
		return fmt.Errorf("list add-ons: %w", err)
	}
	if len(addons) == 0 {
		fmt.Fprintln(output, "No add-on offers are currently advertised.")
		return nil
	}
	printAddons(output, addons)
	return nil
}

func runOrder(ctx context.Context, portal tci.Portal, ui promptUI, output io.Writer) error {
	addons, err := portal.ListAddons(ctx)
	if err != nil {
		return fmt.Errorf("list add-ons: %w", err)
	}
	if len(addons) == 0 {
		return fmt.Errorf("%w: no add-on offers are currently advertised", tci.ErrUnsupported)
	}
	fmt.Fprintln(output, "Available add-ons:")
	printAddons(output, addons)
	selectionText, err := ui.ReadLine("Choose an offer number: ")
	if err != nil {
		return fmt.Errorf("read offer selection: %w", err)
	}
	selection, err := parseSelection(selectionText, len(addons))
	if err != nil {
		return err
	}
	quote, err := portal.PreparePurchase(ctx, addons[selection].ID)
	if err != nil {
		return fmt.Errorf("prepare purchase: %w", err)
	}

	fmt.Fprintln(output, "\nPrepared quote (no order has been submitted):")
	printQuote(output, quote)
	fmt.Fprintln(output, "\nTo submit this order exactly once, type the complete confirmation digest shown above.")
	confirmation, err := ui.ReadLine("Confirmation digest: ")
	if err != nil {
		return fmt.Errorf("read confirmation digest: %w", err)
	}
	if !confirmationMatches(confirmation, quote.ConfirmationDigest) {
		return errConfirmationMismatch
	}
	receipt, err := portal.ConfirmPurchase(ctx, quote, confirmation)
	if err != nil {
		return fmt.Errorf("confirm purchase: %w", err)
	}
	fmt.Fprintln(output, "\nOrder accepted:")
	fmt.Fprintf(output, "Site: %s\n", terminalSafe(string(receipt.Site)))
	fmt.Fprintf(output, "Order ID: %s\n", terminalSafe(receipt.OrderID))
	fmt.Fprintf(output, "Status: %s\n", terminalSafe(receipt.Status))
	fmt.Fprintf(output, "Created: %s\n", receipt.CreatedAt.Format(time.RFC3339))
	return nil
}

func printAddons(output io.Writer, addons []tci.Addon) {
	for index, addon := range addons {
		fmt.Fprintf(output, "\n%d. %s\n", index+1, terminalSafe(addon.Name))
		fmt.Fprintf(output, "   ID: %s\n", terminalSafe(addon.ID))
		if addon.Volume != "" {
			fmt.Fprintf(output, "   Volume: %s\n", terminalSafe(addon.Volume))
		}
		if addon.Amount != "" || addon.Currency != "" {
			fmt.Fprintf(output, "   Price: %s %s\n", terminalSafe(addon.Amount), terminalSafe(addon.Currency))
		}
		if addon.Description != "" && addon.Description != addon.Name {
			fmt.Fprintf(output, "   Description: %s\n", terminalSafe(addon.Description))
		}
	}
}

func printQuote(output io.Writer, quote tci.Quote) {
	fmt.Fprintf(output, "Site: %s\n", terminalSafe(string(quote.Site)))
	fmt.Fprintf(output, "Offer ID: %s\n", terminalSafe(quote.Offer.ID))
	fmt.Fprintf(output, "Name: %s\n", terminalSafe(quote.Offer.Name))
	fmt.Fprintf(output, "Volume: %s\n", terminalSafe(quote.Offer.Volume))
	fmt.Fprintf(output, "Amount: %s\n", terminalSafe(quote.Offer.Amount))
	fmt.Fprintf(output, "Currency: %s\n", terminalSafe(quote.Offer.Currency))
	fmt.Fprintf(output, "Description: %s\n", terminalSafe(quote.Offer.Description))
	fmt.Fprintf(output, "Prepared: %s\n", quote.PreparedAt.Format(time.RFC3339Nano))
	fmt.Fprintf(output, "Expires: %s\n", quote.ExpiresAt.Format(time.RFC3339Nano))
	fmt.Fprintf(output, "Confirmation digest: %s\n", terminalSafe(quote.ConfirmationDigest))
}

func parseSelection(value string, count int) (int, error) {
	if count <= 0 {
		return 0, errors.New("no offers are available")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, errors.New("offer selection must not be empty")
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, errors.New("offer selection must be a number")
		}
	}
	selected, err := strconv.Atoi(value)
	if err != nil || selected < 1 || selected > count {
		return 0, fmt.Errorf("offer selection must be between 1 and %d", count)
	}
	return selected - 1, nil
}

func confirmationMatches(input, digest string) bool {
	if digest == "" || len(input) != len(digest) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(input), []byte(digest)) == 1
}

func terminalSafe(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || unicode.In(character, unicode.Cf) {
			return -1
		}
		return character
	}, value)
}

func writeGlobalUsage(output io.Writer) {
	fmt.Fprintln(output, `Usage:
  tci usage  --site internet|myftth [CAPTCHA options]
  tci addons --site internet|myftth [CAPTCHA options]
  tci order  --site internet|myftth [CAPTCHA options]

Credentials are always requested interactively. Passwords are hidden and are
never accepted as command-line arguments. Orders always require retyping the
complete short-lived confirmation digest; there is no noninteractive bypass.
The order command is experimental and must not be used for a paid order until
the current portal's real offer and receipt markup has been field-validated.

CAPTCHA options:
  --captcha-model FILE         load a strict, versioned model for this site
  --captcha-evaluation FILE    matching report (default: <model>.evaluation.json)
  --captcha-command PATH       execute a solver directly, without a shell
  --captcha-arg ARG            pass ARG directly; repeat for multiple arguments
  --captcha-score SCORE        caller-asserted held-out exact accuracy [0.995,1]
  --captcha-timeout DURATION   command timeout (default 30s)
  --dataset-dir DIRECTORY      opt in to storing manual full-image labels

Use {image} inside a --captcha-arg to place the temporary CAPTCHA image path.
Model, command, and manual/dataset modes are mutually exclusive. Without a
model or command, the image is opened for manual transcription.`)
}

func writeCommandUsage(output io.Writer, command string) {
	fmt.Fprintf(output, "Usage: tci %s --site internet|myftth [--captcha-model FILE [--captcha-evaluation FILE] | --dataset-dir DIRECTORY | --captcha-command PATH --captcha-score SCORE [--captcha-arg ARG ...] [--captcha-timeout 30s]]\n", command)
	if command == "order" {
		fmt.Fprintln(output, "WARNING: order is experimental; do not place a paid order until the current portal markup has been field-validated.")
	}
}
