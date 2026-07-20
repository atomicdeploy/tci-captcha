package captcha

import (
	"bytes"
	"fmt"
	"image"
	"sort"
	"strings"
)

const (
	SegmentationClean = "clean"
	SegmentationRaw   = "raw"
)

// SegmentationPlan binds candidate regions to the exact foreground evidence
// from which they were derived. Raw plans allow recovery when conservative
// cleanup removes a real glyph or changes the content bounds.
type SegmentationPlan struct {
	Segments []image.Rectangle
	Mask     Mask
	Source   string
}

// SegmentCandidates returns deterministic, de-duplicated candidate glyph
// partitions. It combines component gaps, low-ink projection valleys, and
// equal-width fallback cuts on both cleaned and raw masks. Every returned
// candidate contains exactly count non-empty rectangles in reading order.
func SegmentCandidates(processed PreprocessResult, count int) ([][]image.Rectangle, error) {
	plans, err := SegmentationPlans(processed, count)
	if err != nil {
		return nil, err
	}
	result := make([][]image.Rectangle, 0, len(plans))
	seen := make(map[string]struct{})
	for _, plan := range plans {
		key := segmentKey(plan.Segments)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, append([]image.Rectangle(nil), plan.Segments...))
	}
	return result, nil
}

// SegmentationPlans returns clean and raw candidate plans without conflating
// their masks or content bounds.
func SegmentationPlans(processed PreprocessResult, count int) ([]SegmentationPlan, error) {
	if count <= 0 || count > 128 {
		return nil, ErrInvalidProfile
	}
	if err := processed.Clean.validate(); err != nil {
		return nil, err
	}
	if err := processed.Raw.validate(); err != nil {
		return nil, err
	}
	if processed.Clean.Width != processed.Raw.Width || processed.Clean.Height != processed.Raw.Height {
		return nil, ErrInvalidImage
	}
	result := make([]SegmentationPlan, 0, 6)
	seen := make(map[string]struct{})
	add := func(mask Mask, source string, box image.Rectangle, candidate []image.Rectangle) {
		if !validSegments(candidate, count, box) {
			return
		}
		key := source + ":" + segmentKey(candidate)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		result = append(result, SegmentationPlan{
			Segments: append([]image.Rectangle(nil), candidate...),
			Mask:     mask,
			Source:   source,
		})
	}
	addMask := func(mask Mask, source string) {
		box, err := maskBounds(mask)
		if err != nil || box.Dx() < count {
			return
		}
		add(mask, source, box, componentSegments(mask, count, box))
		add(mask, source, box, valleySegments(mask, count, box))
		add(mask, source, box, equalSegments(count, box))
	}
	addMask(processed.Clean, SegmentationClean)
	if !masksEqual(processed.Clean, processed.Raw) {
		addMask(processed.Raw, SegmentationRaw)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("%w: no valid segmentation", ErrInvalidImage)
	}
	return result, nil
}

func masksEqual(left, right Mask) bool {
	return left.Width == right.Width && left.Height == right.Height && bytes.Equal(left.Pixels, right.Pixels)
}

func componentSegments(mask Mask, count int, content image.Rectangle) []image.Rectangle {
	entries := components(mask)
	boxes := make([]image.Rectangle, 0, len(entries))
	for _, entry := range entries {
		if entry.box.Intersect(content).Empty() {
			continue
		}
		boxes = append(boxes, entry.box)
	}
	if len(boxes) < count {
		return nil
	}
	sort.Slice(boxes, func(i, j int) bool {
		if boxes[i].Min.X == boxes[j].Min.X {
			return boxes[i].Max.X < boxes[j].Max.X
		}
		return boxes[i].Min.X < boxes[j].Min.X
	})
	// Merge the closest adjacent groups until the requested count remains.
	for len(boxes) > count {
		mergeAt, smallestGap := 0, int(^uint(0)>>1)
		for index := 0; index < len(boxes)-1; index++ {
			gap := boxes[index+1].Min.X - boxes[index].Max.X
			if gap < smallestGap {
				smallestGap, mergeAt = gap, index
			}
		}
		boxes[mergeAt] = boxes[mergeAt].Union(boxes[mergeAt+1])
		boxes = append(boxes[:mergeAt+1], boxes[mergeAt+2:]...)
	}
	boundaries := make([]int, 0, count+1)
	boundaries = append(boundaries, content.Min.X)
	for index := 0; index < len(boxes)-1; index++ {
		boundary := (boxes[index].Max.X + boxes[index+1].Min.X) / 2
		boundaries = append(boundaries, boundary)
	}
	boundaries = append(boundaries, content.Max.X)
	return rectanglesFromBoundaries(boundaries, content.Min.Y, content.Max.Y)
}

func valleySegments(mask Mask, count int, content image.Rectangle) []image.Rectangle {
	if count == 1 {
		return []image.Rectangle{content}
	}
	projection := make([]int, mask.Width)
	for y := content.Min.Y; y < content.Max.Y; y++ {
		for x := content.Min.X; x < content.Max.X; x++ {
			if mask.At(x, y) {
				projection[x]++
			}
		}
	}
	width := content.Dx()
	minimumWidth := max(1, width/(count*4))
	boundaries := make([]int, 1, count+1)
	boundaries[0] = content.Min.X
	for part := 1; part < count; part++ {
		target := content.Min.X + part*width/count
		radius := max(2, width/(count*2))
		low := max(boundaries[len(boundaries)-1]+minimumWidth, target-radius)
		high := min(content.Max.X-(count-part)*minimumWidth, target+radius)
		if low > high {
			return nil
		}
		best := low
		bestCost := int(^uint(0) >> 1)
		for x := low; x <= high; x++ {
			// Ink is much more expensive than modest distance from the
			// expected cut, which makes this robust to uneven glyph widths.
			cost := projection[min(x, mask.Width-1)]*width + abs(x-target)
			if cost < bestCost {
				best, bestCost = x, cost
			}
		}
		boundaries = append(boundaries, best)
	}
	boundaries = append(boundaries, content.Max.X)
	return rectanglesFromBoundaries(boundaries, content.Min.Y, content.Max.Y)
}

func equalSegments(count int, content image.Rectangle) []image.Rectangle {
	boundaries := make([]int, count+1)
	for index := 0; index <= count; index++ {
		boundaries[index] = content.Min.X + index*content.Dx()/count
	}
	return rectanglesFromBoundaries(boundaries, content.Min.Y, content.Max.Y)
}

func rectanglesFromBoundaries(boundaries []int, minY, maxY int) []image.Rectangle {
	if len(boundaries) < 2 {
		return nil
	}
	result := make([]image.Rectangle, 0, len(boundaries)-1)
	for index := 0; index < len(boundaries)-1; index++ {
		result = append(result, image.Rect(boundaries[index], minY, boundaries[index+1], maxY))
	}
	return result
}

func validSegments(candidate []image.Rectangle, count int, content image.Rectangle) bool {
	if len(candidate) != count {
		return false
	}
	previous := content.Min.X
	for _, region := range candidate {
		if region.Empty() || region.Min.X != previous || region.Min.X < content.Min.X ||
			region.Max.X > content.Max.X || region.Min.Y < content.Min.Y || region.Max.Y > content.Max.Y {
			return false
		}
		previous = region.Max.X
	}
	return previous == content.Max.X
}

func segmentKey(candidate []image.Rectangle) string {
	var key strings.Builder
	for _, region := range candidate {
		fmt.Fprintf(&key, "%d,%d,%d,%d;", region.Min.X, region.Min.Y, region.Max.X, region.Max.Y)
	}
	return key.String()
}

func abs(value int) int {
	if value < 0 {
		return -value
	}
	return value
}
