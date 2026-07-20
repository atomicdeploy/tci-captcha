// Package tci provides a single client contract for Iran Telecommunication
// Company internet customer portals.
package tci

import (
	"context"
	"errors"
	"time"
)

// Site identifies one of TCI's independent customer portals.
type Site string

const (
	SiteInternet Site = "internet"
	SiteFTTH     Site = "myftth"
)

var (
	ErrLowConfidence                = errors.New("captcha confidence is below the configured threshold")
	ErrCaptchaRejected              = errors.New("captcha was rejected")
	ErrAuthRejected                 = errors.New("authentication was rejected")
	ErrSessionExpired               = errors.New("session has expired")
	ErrRateLimited                  = errors.New("portal rate limit reached")
	ErrProtocolChanged              = errors.New("portal response format has changed")
	ErrUnsupported                  = errors.New("operation is not supported by the observed portal contract")
	ErrPurchaseConfirmationRequired = errors.New("purchase requires explicit confirmation")
	ErrPurchaseAmbiguous            = errors.New("purchase outcome is ambiguous; inspect order history before retrying")
)

// Credentials are used only for the duration of Login. Implementations must
// not log or persist them.
type Credentials struct {
	Username string
	Password string
}

// Usage is a normalized view of the remaining service traffic reported by a
// portal. Display preserves the human-readable source value while Bytes is set
// only when the source unit can be converted without guessing. Portal labels
// such as KB, MB, GB, and TB are interpreted using binary multiples (1024^n).
// This is a conservative parser convention pending authenticated field
// validation against both portals.
type Usage struct {
	Site       Site
	Display    string
	Bytes      int64
	BytesKnown bool
	ObservedAt time.Time
}

// Addon is an extra-volume offer discoverable without creating an order.
type Addon struct {
	ID          string
	Name        string
	Volume      string
	Amount      string
	Currency    string
	Description string
}

// Quote is a side-effect-free purchase preview. ConfirmationDigest is a
// short-lived binding over the exact offer and price that must be passed back
// to ConfirmPurchase.
type Quote struct {
	Site               Site
	Offer              Addon
	ConfirmationDigest string
	PreparedAt         time.Time
	ExpiresAt          time.Time
}

// Receipt is returned only after a portal has unambiguously accepted an order.
type Receipt struct {
	Site      Site
	OrderID   string
	Status    string
	CreatedAt time.Time
}

// Portal is implemented independently by the legacy ADSL/VDSL panel and the
// FTTH support panel.
type Portal interface {
	Login(context.Context, Credentials) error
	Usage(context.Context) (Usage, error)
	ListAddons(context.Context) ([]Addon, error)
	PreparePurchase(context.Context, string) (Quote, error)
	ConfirmPurchase(ctx context.Context, quote Quote, confirmationDigest string) (Receipt, error)
}
