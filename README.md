# TCI CAPTCHA and customer-portal client

`tci-captcha` is a CGO-free Go client for the two Iran Telecommunication
Company customer portals:

- [internet.tci.ir/panel](https://internet.tci.ir/panel/) for the legacy
  ADSL/VDSL panel;
- [myftth.tci.ir/login](https://myftth.tci.ir/login/) for the FTTH support
  panel.

The fixture-tested implementation keeps each CAPTCHA, cookie jar, CSRF value,
and form action in one serialized login transaction. It is designed to read
remaining traffic, discover extra-volume offers, prepare a side-effect-free
quote, and submit that exact quote once after an explicit human confirmation.
Those authenticated operations remain **experimental** until the real account
markup listed below has been validated.

Use it only with an account you are authorized to access, at normal interactive
rates, and subject to TCI's applicable terms. It is not a bulk-account,
credential-testing, CAPTCHA-farming, or unattended purchasing tool.

## Current validation status

| Capability | `internet.tci.ir` | `myftth.tci.ir` |
|---|---:|---:|
| Public login/CAPTCHA contract inspected live | Yes | Yes |
| Cookie-bound login exercised with fixture servers | Yes | Yes |
| Successful login exercised against a real account | Not yet | Not yet |
| Traffic and session-expiry parsing covered by tests | Yes | Yes |
| Read-only offer discovery and quote covered by tests | Yes | Yes |
| Real offer, checkout, and receipt markup validated | Not yet | Not yet |
| Manual CAPTCHA fallback | Yes | Yes |
| External recognizer adapter with confidence gate | Yes | Yes |
| Built-in field-validated automatic model | **Not yet** | **Not yet** |

The final row is important: the earlier repositories did not contain ground
truth or a trained model. `captcha.NewDefaultSolver` therefore abstains instead
of inventing a confident answer. The CLI implements an interactive manual flow
and accepts separately validated recognizers, but neither real portal is
declared end-to-end supported until authorized field validation and real
held-out labels exist.

The model export workflow enforces a deterministic SHA-256 train/holdout split
and emits per-profile exact-string accuracy, character accuracy, and abstention
metrics. Training-set self-checks alone never authorize export. See
[`dataset/README.md`](dataset/README.md) for the labeling and gated export flow.

## Build and run

Go 1.25.12 or newer is required. Earlier Go 1.25 patch releases contain
standard-library vulnerabilities reachable through this module.

```powershell
go test ./...
New-Item -ItemType Directory -Force build | Out-Null
go build -trimpath -o build/tci.exe ./cmd/tci
go build -trimpath -o build/tci-label.exe ./cmd/tci-label
```

The CLI never accepts a password on the command line. It prompts for the
username, hides the password, opens the CAPTCHA in the default image viewer,
and asks for its text.

```powershell
./build/tci.exe usage  --site internet
./build/tci.exe usage  --site myftth
./build/tci.exe addons --site myftth
./build/tci.exe order  --site myftth
```

`order` is experimental: it first prints the available offers, then a complete
quote. No POST is made until the complete, short-lived confirmation digest is
typed back. There is intentionally no unattended purchase switch. Do not use
it for a paid order until the current portal's real offer and receipt markup
has been validated; start with `usage` and `addons`.

To collect a label only after TCI accepts a manual login, opt in to a local
dataset directory:

```powershell
./build/tci.exe usage --site myftth --dataset-dir ./private-captcha-data
```

Never commit a private dataset, cookies, HAR files, account HTML, passwords,
CSRF values, balances, or payment details.

### Validated model file

After a portal-specific model passes the gated export workflow, load that
versioned JSON artifact together with its evaluation report:

```powershell
./build/tci.exe usage --site internet --captcha-model ./legacy-field-v2.json
./build/tci.exe usage --site myftth --captcha-model ./ftth-field-v2.json
```

By default the CLI loads the deterministic adjacent path
`<model>.evaluation.json`, exactly as `tci-label` exports it. Use
`--captcha-evaluation FILE` only when the matching report is stored elsewhere.
Both files are read through bounded, strict JSON decoders. Before credentials,
portal construction, or any request, the CLI requires a passing report with an
exact model ID, profile, and canonical model SHA-256 binding, plus at least 200
holdout images, 99.5% exact-string accuracy, 99.9% character accuracy, and zero
abstentions. It then constructs an immutable validated solver. A model is bound
to its declared site profile: an FTTH model cannot be used with
`--site internet`, or vice versa. The portal client is configured with the
complete validated profile embedded in the model. Site identity,
dimensions, alphabet, answer lengths, case policy, confidence floor, and
resource limits therefore remain bound together from CAPTCHA acquisition
through answer submission. A model cannot change the portal's observed image
geometry or the client's resource ceilings; those invariants must match the
built-in site contract.

Bundle validation detects inconsistency, accidental substitution, or corruption;
the SHA-256 value is not a signature or cryptographic attestation of provenance,
and it does not prove somebody else's reported accuracy is truthful. Use only a
bundle produced from your trusted, human-verified dataset by the paired export
workflow.

`--captcha-model`, `--captcha-command`, and manual `--dataset-dir` capture are
mutually exclusive; `--captcha-evaluation` is valid only with a model. A
missing, malformed, oversized, unsupported-version, mismatched, failed,
weak-gate, or wrong-site bundle fails before credentials are requested or
network access.

### External automatic recognizer

An executable recognizer receives only the temporary image path. `{image}` can
be placed in a repeated argument. The score is held-out, portal/profile-specific
exact-string accuracy and must be at least `0.995`—not an optimistic guess.

```powershell
./build/tci.exe usage --site myftth `
  --captcha-command C:\path\to\recognizer.exe `
  --captcha-arg '{image}' `
  --captcha-score 0.997
```

Lower or non-finite accuracy values fail before image decoding or execution.
Scores below `0.995` are rejected while parsing the CLI, before a portal client
is created or any network request can occur.
External commands run directly, without a shell, with a timeout and a
mode-0600 image inside a private mode-0700 temporary directory where the host
supports Unix permission bits. Cleanup is verified; a cleanup failure clears
the result and fails closed instead of submitting an answer while bytes remain.

## Library example

```go
solver := captcha.NewManualSolver(func(ctx context.Context, challenge captcha.Challenge) (string, error) {
    // Present challenge.Image to a trusted user interface and return its text.
    return promptHuman(ctx, challenge)
})

client, err := ftth.New(solver)
if err != nil {
    return err
}
if err := client.Login(ctx, tci.Credentials{Username: username, Password: password}); err != nil {
    return err
}

remaining, err := client.Usage(ctx)
```

Offer discovery is read-only. Purchasing is deliberately two phase so an
application can render the complete quote and obtain a fresh, explicit human
confirmation before the single submission:

```go
offers, err := client.ListAddons(ctx)
quote, err := client.PreparePurchase(ctx, offers[0].ID)
// Display every quote field to the authorized account holder. Do not derive
// or reuse confirmation automatically.
receipt, err := client.ConfirmPurchase(ctx, quote, humanConfirmation)
```

If confirmation returns `tci.ErrPurchaseAmbiguous`, inspect the portal's order
history before doing anything else; never retry that quote or POST.

The legacy client has the same interface under `legacy.New`. See
[`docs/protocol.md`](docs/protocol.md) for the observed form contracts and
[`SECURITY.md`](SECURITY.md) before enabling purchase code.

`WithHTTPClient` copies transport, timeout, and redirect settings, but neither
portal client imports or mutates the caller's cookie jar. Each client owns a
private jar, and each explicit `Login` starts a fresh session. In particular,
legacy `Login` returns `*legacy.ExistingAuthenticatedSessionError` instead of
silently adopting an already-authenticated page whose account identity cannot
be proven against the supplied credentials.

## Why is there no native API?

Neither portal advertises API documentation, OAuth/application credentials,
versioned schemas, idempotency keys, a sandbox, or a machine-readable endpoint
catalogue. The observed systems are server-rendered PHP/HTML flows protected by
sessions, CSRF values, and CAPTCHAs.

The reason TCI has not published an API is not stated publicly. A reasonable
inference is that these are legacy customer-facing billing systems, and a
supported API would require long-term versioning, scoped authentication, fraud
controls, duplicate-order protection, partner onboarding, monitoring, and a
support commitment. CAPTCHA also signals that unattended automation is not a
supported access pattern. An official read/ordering API with scoped tokens,
idempotency keys, signed receipts, and a sandbox would be safer for customers
and for TCI than HTML automation.

## Data needed to finish automatic OCR and live validation

Please do **not** send credentials, cookies, OTPs, or payment data. The useful
inputs are:

1. real CAPTCHA images with verified full labels from normal login attempts—
   collect until the deterministic split reports at least 200 unique holdout
   images per portal (preferably 1,250 or more total, and ideally several
   thousand for calibration);
2. an authenticated FTTH tab in the connected Chrome profile, left on the
   dashboard, so read-only routes and markup can be inspected; and
3. sanitized authenticated dashboard, add-on, quote, and receipt HTML for the
   legacy portal (remove all tokens and account-specific values), or a logged-in
   browser tab for that portal.

The 30 inherited legacy images remain unlabeled and are not counted as test
evidence. Use the loopback-only labeler described in
[`dataset/README.md`](dataset/README.md) for corrections and review.
Rejected automatic approaches and their frozen metrics are recorded in
[`docs/ocr-evaluation.md`](docs/ocr-evaluation.md).

## Prototype migration

The final repository starts from a clean history. The two draft pull requests
remain available as provenance, but their obsolete Python/JavaScript source and
unlicensed font are not copied into this repository. Their audit and the reasons
the old implementations were replaced are recorded in
[`docs/prototype-audit.md`](docs/prototype-audit.md).

## Licensing status

No project license has been selected. Public repository visibility alone does
not grant reuse rights; the repository owner must choose a project license
before describing this code as open source. Dependency notices are recorded in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
