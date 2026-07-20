package captcha

import (
	"fmt"
	"image"
	"math"
)

// GlyphFeatures tightly crops a foreground region, scales it with preserved
// aspect ratio into a fixed grid, centers it, then L2-normalizes the flattened
// row-major values. This makes model features independent of glyph position
// and absolute source size.
func GlyphFeatures(mask Mask, region image.Rectangle, featureWidth, featureHeight int) ([]float64, error) {
	if err := mask.validate(); err != nil {
		return nil, err
	}
	if featureWidth <= 0 || featureHeight <= 0 || featureWidth > 128 || featureHeight > 128 {
		return nil, ErrInvalidModel
	}
	region = region.Intersect(image.Rect(0, 0, mask.Width, mask.Height))
	if region.Empty() {
		return nil, fmt.Errorf("%w: empty glyph region", ErrInvalidImage)
	}
	tight := image.Rectangle{Min: region.Max, Max: region.Min}
	found := false
	for y := region.Min.Y; y < region.Max.Y; y++ {
		for x := region.Min.X; x < region.Max.X; x++ {
			if !mask.At(x, y) {
				continue
			}
			found = true
			if x < tight.Min.X {
				tight.Min.X = x
			}
			if y < tight.Min.Y {
				tight.Min.Y = y
			}
			if x+1 > tight.Max.X {
				tight.Max.X = x + 1
			}
			if y+1 > tight.Max.Y {
				tight.Max.Y = y + 1
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("%w: empty glyph", ErrInvalidImage)
	}

	usableWidth, usableHeight := max(featureWidth-2, 1), max(featureHeight-2, 1)
	scale := math.Min(float64(usableWidth)/float64(tight.Dx()), float64(usableHeight)/float64(tight.Dy()))
	scaledWidth := max(1, min(featureWidth, int(math.Round(float64(tight.Dx())*scale))))
	scaledHeight := max(1, min(featureHeight, int(math.Round(float64(tight.Dy())*scale))))
	offsetX := (featureWidth - scaledWidth) / 2
	offsetY := (featureHeight - scaledHeight) / 2
	features := make([]float64, featureWidth*featureHeight)
	for targetY := 0; targetY < scaledHeight; targetY++ {
		sourceY := tight.Min.Y + min(tight.Dy()-1, targetY*tight.Dy()/scaledHeight)
		for targetX := 0; targetX < scaledWidth; targetX++ {
			sourceX := tight.Min.X + min(tight.Dx()-1, targetX*tight.Dx()/scaledWidth)
			if mask.At(sourceX, sourceY) {
				features[(offsetY+targetY)*featureWidth+offsetX+targetX] = 1
			}
		}
	}
	return normalizeFeatureVector(features)
}

func normalizeFeatureVector(features []float64) ([]float64, error) {
	result := append([]float64(nil), features...)
	sumSquares := 0.0
	for _, value := range result {
		if value < 0 || value > 1 || math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, ErrInvalidModel
		}
		sumSquares += value * value
	}
	if sumSquares == 0 {
		return nil, fmt.Errorf("%w: empty feature vector", ErrInvalidModel)
	}
	norm := math.Sqrt(sumSquares)
	for index := range result {
		result[index] /= norm
	}
	return result, nil
}
