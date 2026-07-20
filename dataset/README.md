# CAPTCHA dataset

This directory contains original CAPTCHA images and append-only, human-verified
labels. It must never contain usernames, passwords, cookies, CSRF tokens,
account HTML, HAR files, or purchase data.

Dataset images are restricted to fully decodable, profile-sized JPEG or PNG
files. GIF is deliberately excluded so every stored image is directly
labelable by the bundled UI and represents exactly one frame.

The 30 images currently under `images/internet/` came from the earlier
`tci-captcha-test` attempt. They are intentionally **unlabeled**: neither prior
pull request included ground truth, and guessing labels would create a false
accuracy claim.

To review and label those 30 checked-in images, run the loopback-only labeling
tool against this directory from the repository root:

```powershell
go run ./cmd/tci-label --dataset ./dataset
```

For newly captured field samples, keep using a separate private root such as
`./private-captcha-data`; copy or explicitly import any inherited images you
want included in that training corpus.

Then open `http://127.0.0.1:8765/`. Labels are appended to `labels.jsonl` with
schema version, site, image digest, and timestamps. Labeled images remain in
the UI so a later correction can append a replacement record; readers select
the latest record for that site and digest.

The store preserves a bounded site-safe raw label envelope rather than
hard-coding today's answer length: digits for the legacy portal and ASCII
letters/digits for FTTH, from 1 through 128 characters. The selected training
profile performs the exact charset, length, and case-policy validation. Legacy
Persian and Arabic-Indic digits are canonicalized to ASCII at the store
boundary.

Multiple `Store` values in one process coordinate when they resolve to the
same canonical dataset root. This is not a cross-process lock: run only one
writer process for a dataset root at a time (including the labeler and CLI).

After every character in the selected profile has human-verified coverage in
the training partition, train and export a deterministic portable model:

```powershell
go run ./cmd/tci-label --dataset ./private-captcha-data --train-site internet --model-id legacy-field-v2 --export-model ./legacy-field-v2.json
```

Use `--train-site myftth` for FTTH. Export refuses to overwrite an existing
file. The command assigns each original image digest to a stable 20% holdout
bucket, trains only on the other buckets, and creates
`<model>.evaluation.json`. Export is refused unless the disjoint holdout meets
the default gate of at least 200 held-out images, 99.5% exact-string accuracy,
99.9% character accuracy, and zero abstentions. The model file is published
only after its matching report; a model-publication failure rolls the report
back. The report binds both the exact model JSON and labeled ground-truth
snapshot by SHA-256. The split and policy can be reproduced with
`--split-seed`, `--holdout-percent`,
`--min-holdout-images`, `--min-exact-accuracy`, `--min-character-accuracy`, and
`--max-abstention-rate`.

Model schema v2 and evaluation-report schema v2 embed the complete validated
profile, including dimensions, canonical charset, answer lengths, case policy,
confidence floor, and byte/pixel limits. A solver rejects a challenge unless
its resolved profile matches every bound field exactly. Reports also hash the
profile, exact model JSON, and canonicalized ground-truth snapshot.

Once an exported model passes the gate, use it in the interactive client:

```powershell
go run ./cmd/tci usage --site internet --captcha-model ./legacy-field-v2.json
go run ./cmd/tci usage --site myftth --captcha-model ./ftth-field-v2.json
```

The CLI automatically loads `<model>.evaluation.json`; use
`--captcha-evaluation FILE` only if the matching report lives at another path.
Runtime use requires the report to pass validation, bind the exact model ID,
profile, and canonical model SHA-256, and meet the fixed production floor of
200 holdout images, 99.5% exact-string accuracy, 99.9% character accuracy, and
zero abstentions. This integrity binding is not a signature or attestation of
who produced the files, so use only bundles built from a trusted dataset.

The selected `--site` must match the model's bound profile name. The CLI passes
the model's complete validated profile to the relevant portal client,
preserving that contract through CAPTCHA acquisition and answer submission.
Observed site geometry and image-resource ceilings must still equal the
built-in portal contract; a model can customize only the answer alphabet,
length, case policy, and confidence floor.

The default FTTH profile is inferred from Securimage upstream defaults, not
yet verified as TCI's deployed setting. Upstream uses the mixed alphabet
`abcdefghijkmnopqrstuvwxzyABCDEFGHJKLMNPQRSTUVWXZY0123456789` with
case-insensitive comparison; the bound default therefore canonicalizes ASCII
answers to lowercase and stores the lowercase alphabet plus digits. Once field
labels verify a different deployment, export-only overrides are available:

```powershell
go run ./cmd/tci-label --dataset ./private-captcha-data --train-site myftth `
  --profile-charset 'abcdefghijkmnopqrstuvwxzyABCDEFGHJKLMNPQRSTUVWXZY0123456789' `
  --profile-case-policy exact --profile-min-length 6 --profile-max-length 6 `
  --export-model ./ftth-field-v2.json
```

Valid case policies are `exact` and `ascii-lower`. Profile overrides are
rejected in labeling-UI mode and invalid or site-mismatched profiles fail
closed. Keep raw human labels in the dataset; training and holdout apply the
same bound canonicalization before templates, digests, or metrics.

Keep the default seed fixed before collecting or inspecting results. The
promotion flags may tighten the production floor but cannot weaken it; tuning
the seed or thresholds against the same labeled corpus invalidates that corpus
as release holdout evidence.

Training also fails closed for an empty split, missing training-character
coverage, ambiguous image segmentation, malformed records, or a model that
cannot reproduce every training label. A training self-check is diagnostic;
only the digest-disjoint holdout metrics are promotion evidence. Exported
models are never automatically embedded or trusted; applications must
explicitly load the JSON with `captcha.LoadModelJSON` and construct
the solver with `solver, err := captcha.NewModelSolver(model)`. CLI file loaders
can use `captcha.LoadModelJSONReader`, which strictly parses a bounded stream.
Library applications that want the CLI's promotion guard should also load the
adjacent report with `dataset.LoadEvaluationJSONReader` and call
`dataset.ValidateModelEvaluationBundle` before constructing the solver.

Release evaluation must split by original image digest. Augmented derivatives
of the same image may not appear in both training and validation/test sets.
The built-in split prevents exact-digest overlap, but cannot recognize an
augmented derivative automatically; collectors must preserve the original
digest or group provenance themselves.
