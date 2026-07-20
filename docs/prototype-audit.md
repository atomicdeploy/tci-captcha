# Prototype audit and migration

The final repository uses a clean history and one Go module. The two prototypes
remain available in their original repositories for provenance; their commit
histories are not imported into the final repository.

## [`tci-captcha-test` pull request 2](https://github.com/atomicdeploy/tci-captcha-test/pull/2)

The draft pull request contained a Python/OpenCV/PyTorch service, JavaScript
wrapper, an empty template directory, and 30 unlabeled 306×64 JPEG samples. No
trained model was committed, so the default service could not recognize a
CAPTCHA. Horizontal flips were also used as an augmentation without correcting
the sequence label. The pull request had no review comments, review threads,
checks, or CI results to resolve.

## [`tci-captcha-test2` pull request 1](https://github.com/atomicdeploy/tci-captcha-test2/pull/1)

The second draft contained a Node.js threshold/segmentation labeler prototype.
On a fresh 40-image sample, its threshold-128 heuristic produced one merged
component in 39 images and did not recover the required 5–7 digits. Its proxy
also did not preserve the session cookie that binds a CAPTCHA to login. This
pull request likewise had no review comments, review threads, or checks.

## What the unified implementation changes

- one CGO-free Go module and shared typed API;
- independent cookie-backed clients for the legacy and FTTH portals;
- bounded redirects, bodies, image decoding, and timeouts;
- confidence-gated automatic, external-command, and manual CAPTCHA solvers;
- an append-only, content-addressed dataset with correction history;
- a local-only labeling UI;
- read-only traffic/add-on discovery and one-use, two-phase purchase safety;
- fixture, race, vet, and cross-compilation checks in CI.

The old prototype source and unlicensed bundled font remain only in the
original prototype repositories; they are absent from both the working tree and
history of the clean final repository.
