# OCR evaluation record

No automatic model is bundled because none of the available candidates met a
safe exact-string threshold.

## FTTH synthetic benchmark

The evaluation corpus was generated with the stock visual configuration of
[dapphp/Securimage at commit `864ba75`](https://github.com/dapphp/securimage/tree/864ba7505e1bd36ee73f04d8471d86e1f821d754): 215×80 PNGs, six
characters, the stock charset/font, global perturbation, lines, and noise.
It is useful for rejecting weak approaches, but it is not a substitute for a
real portal holdout.

Securimage upstream defaults to case-insensitive comparison. This benchmark
does not prove that TCI retained that setting; the library represents it as an
explicit `ascii-lower` profile policy until field labels establish otherwise.

| Candidate | Frozen set | Exact string | Character accuracy | Decision |
|---|---:|---:|---:|---|
| Pure-Go HOG/pixel/projection centroids | 1,002 | 0% | 29.01% | Reject |
| Small TensorFlow.js MLP | 1,000 | 0% | 3.30% | Reject |
| `sml2h3/ddddocr` beta ONNX, case-sensitive | 500 | 1.0% | 46.43% | Reject |
| `sml2h3/ddddocr` beta ONNX, case-insensitive | 500 | 25.2% | 79.67% | Reject |

The ONNX experiment used
[`sml2h3/ddddocr`](https://github.com/sml2h3/ddddocr) at commit
`c40f56f95412e10bcb9bd0bd24411e92f896d238`,
[`yalue/onnxruntime_go`](https://github.com/yalue/onnxruntime_go) at commit
`2215308`, and Microsoft ONNX Runtime 1.24.1. It stayed isolated because its
accuracy was inadequate, it would add roughly 68 MiB of model/runtime binaries,
and the repository's MIT license does not separately identify the pretrained
weight provenance.

## Legacy portal

The inherited 30 JPEGs have no ground-truth labels. Visual guesses are not
accepted as test data, so no legacy accuracy number is reported.

## Promotion criteria

An automatic solver may become a default only when all of the following are
recorded for each portal separately:

1. a digest-separated, human-verified real train/validation/test corpus;
2. exact-string accuracy and calibrated abstention thresholds on the untouched
   real test split;
3. false-submission and CAPTCHA-rejection rates from authorized, rate-limited
   field validation; and
4. model, dataset, and third-party license provenance.

Character accuracy is diagnostic only. A six-character result with 80% average
character accuracy has an approximate all-correct rate of only 26%, which is
consistent with the observed case-insensitive benchmark and is unsafe to
submit automatically.
