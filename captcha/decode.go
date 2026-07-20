package captcha

import (
	"bytes"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"strings"
)

var decodedContentTypes = map[string]string{
	"gif":  "image/gif",
	"jpeg": "image/jpeg",
	"png":  "image/png",
}

// DecodeImage validates byte and decoded-pixel bounds before decoding. It also
// requires the exact dimensions declared by the resolved profile. The returned
// format is one of gif, jpeg, or png.
func DecodeImage(challenge Challenge) (image.Image, string, error) {
	profile, err := resolveProfile(challenge)
	if err != nil {
		return nil, "", err
	}
	if len(challenge.Image) == 0 || int64(len(challenge.Image)) > profile.MaxImageBytes {
		return nil, "", fmt.Errorf("%w: encoded byte limit exceeded", ErrInvalidImage)
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(challenge.Image))
	if err != nil {
		return nil, "", fmt.Errorf("%w: unsupported or malformed encoding", ErrInvalidImage)
	}
	expectedType, supported := decodedContentTypes[format]
	if !supported {
		return nil, "", fmt.Errorf("%w: unsupported encoding", ErrInvalidImage)
	}
	pixels, ok := checkedPixels(config.Width, config.Height)
	if !ok || pixels > profile.MaxPixels {
		return nil, "", fmt.Errorf("%w: decoded pixel limit exceeded", ErrInvalidImage)
	}
	if config.Width != profile.Width || config.Height != profile.Height {
		return nil, "", fmt.Errorf("%w: dimensions do not match profile", ErrInvalidImage)
	}
	if challenge.ContentType != "" {
		mediaType, _, parseErr := mime.ParseMediaType(challenge.ContentType)
		if parseErr != nil {
			return nil, "", fmt.Errorf("%w: malformed content type", ErrInvalidImage)
		}
		mediaType = strings.ToLower(mediaType)
		if mediaType == "image/jpg" {
			mediaType = "image/jpeg"
		}
		if mediaType != expectedType {
			return nil, "", fmt.Errorf("%w: content type does not match encoding", ErrInvalidImage)
		}
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(challenge.Image))
	if err != nil || decodedFormat != format {
		return nil, "", fmt.Errorf("%w: image decode failed", ErrInvalidImage)
	}
	bounds := decoded.Bounds()
	if bounds.Dx() != config.Width || bounds.Dy() != config.Height {
		return nil, "", fmt.Errorf("%w: decoded dimensions changed", ErrInvalidImage)
	}
	return decoded, format, nil
}
