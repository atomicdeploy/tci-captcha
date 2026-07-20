# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting flow when it is enabled;
otherwise contact the repository owner through a private channel. Do not
include TCI credentials, cookies, CAPTCHA answers, account identifiers, or
payment details in a public issue.

## Security boundaries

- Credentials are used only for a serialized login attempt and are not stored.
- Portal responses, redirects, and image sizes are bounded and validated.
- State-changing endpoints are learned only from same-origin HTML forms served
  in the authenticated session; the clients do not guess purchase URLs.
- `PreparePurchase` is read-only. `ConfirmPurchase` requires the exact,
  short-lived digest for that quote and consumes it before network I/O.
- An ambiguous purchase response is never retried automatically. Check the
  account's order history before attempting another purchase.
- A custom `RoundTripper` must not retry POST requests. The clients cannot make
  an arbitrary transport idempotent, and a purchase whose response is lost has
  an unknown outcome until the account's order history is checked.
- External CAPTCHA commands receive an image file, never portal cookies or
  credentials. The file is isolated in a per-run private directory; cleanup
  failure invalidates any result. Treat commands and model files as trusted
  local code/data.

The upstream portals are undocumented and can change without notice. Review a
quote carefully and start with read-only operations after every client upgrade.
