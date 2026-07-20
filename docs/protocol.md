# Observed portal contracts

Last inspected: 2026-07-20. These are undocumented HTML contracts, not public
TCI APIs. The clients parse the current page and fail closed with a typed error
when a required field, origin, or success marker is absent.

## `internet.tci.ir`

1. `GET https://internet.tci.ir/panel/` creates a cookie-backed session.
2. The returned login form has a session-specific action under
   `/panel/login/<opaque value>`.
3. Its CAPTCHA image is identified by `#loginCaptchaImage` and a relative
   `/panel/captcha/?r=<opaque value>` URL.
4. The client submits the exact observed action and the fields `redirect`,
   `username`, `password`, `captcha`, and `LoginFromWeb=1` with the same cookie
   jar. CAPTCHA image and login action are never mixed across sessions.
5. Remaining traffic is parsed from authenticated HTML using labels including
   `میزان ترافیک رزرو شما`; numeric values are normalized from Persian or
   Arabic digits.

The public `/panel/quickpay` page has a different, intentionally unsupported
flow (`username`, numeric `captcha`, and `action=QuickPayLogin`). It was
inspected read-only and was not submitted.

## `myftth.tci.ir`

1. `GET https://myftth.tci.ir/` redirects to `/login/` and creates a PHP
   session.
2. The server-rendered form posts to the current page with `username`,
   `password`, `captchaCode`, and a hidden `csrfToken`.
3. The CAPTCHA is served from
   `/login/securimage/securimage_show.php`. Its observed 215×80 PNG output and
   defaults match the open-source [Securimage at commit `864ba75`](https://github.com/dapphp/securimage/tree/864ba7505e1bd36ee73f04d8471d86e1f821d754)
   family. Upstream's default alphabet is
   `abcdefghijkmnopqrstuvwxzyABCDEFGHJKLMNPQRSTUVWXZY0123456789` and its
   default comparison is case-insensitive. The library's inferred FTTH profile
   therefore binds the canonical lowercase alphabet and `ascii-lower` answer
   policy. These settings remain an inference until human-labeled TCI field
   challenges verify them; a field-verified model must embed its exact profile.
4. The CSRF value, CAPTCHA, cookies, and submitted form come from one serialized
   login transaction.

## Authenticated reads and purchases

No documented endpoint catalogue, schema, version, or idempotency contract was
found or advertised for either observed portal. After login, each client
therefore:

- follows only bounded HTTPS requests on the configured origin;
- discovers read-only dashboard links from the returned HTML;
- parses traffic values with explicit units and preserves the original text;
- recognizes add-ons only when the page exposes an explicit same-origin POST
  form with an offer identifier and a price/currency;
- creates a local, expiring quote without submitting the form;
- performs at most one POST after the caller returns the quote's exact
  confirmation digest; and
- reports an ambiguous result after a timeout or unrecognized receipt instead
  of retrying a potentially successful purchase.

Authenticated dashboard and purchase markup must be revalidated against a
real account before declaring an end-to-end portal version supported. Sanitized
HTML fixtures must exclude cookies, CSRF values, account identifiers, balances,
and payment details.
