package captcha

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"sort"
)

// PreprocessConfig controls deterministic foreground extraction and removal of
// isolated dots and long one-pixel noise strokes.
type PreprocessConfig struct {
	BackgroundDistance int     `json:"background_distance"`
	MinComponentPixels int     `json:"min_component_pixels"`
	MaxLineThickness   int     `json:"max_line_thickness"`
	MinLineAspectRatio float64 `json:"min_line_aspect_ratio"`
}

// DefaultPreprocessConfig returns conservative defaults suitable for both TCI
// profiles. A model may store tuned values in its versioned JSON.
func DefaultPreprocessConfig() PreprocessConfig {
	return PreprocessConfig{
		BackgroundDistance: 36,
		MinComponentPixels: 3,
		MaxLineThickness:   1,
		MinLineAspectRatio: 8,
	}
}

func (config PreprocessConfig) validate() error {
	if config.BackgroundDistance <= 0 || config.BackgroundDistance > 441 ||
		config.MinComponentPixels <= 0 || config.MinComponentPixels > 10000 ||
		config.MaxLineThickness < 0 || config.MaxLineThickness > 32 ||
		config.MinLineAspectRatio < 1 || math.IsNaN(config.MinLineAspectRatio) ||
		math.IsInf(config.MinLineAspectRatio, 0) {
		return ErrInvalidModel
	}
	return nil
}

// Mask stores a row-major binary image. Pixels contains only zero and one.
type Mask struct {
	Width  int
	Height int
	Pixels []uint8
}

// NewMask creates an empty bounded binary mask.
func NewMask(width, height int) (Mask, error) {
	pixels, ok := checkedPixels(width, height)
	if !ok || pixels > absoluteMaxPixels || pixels > int64(int(^uint(0)>>1)) {
		return Mask{}, ErrInvalidImage
	}
	return Mask{Width: width, Height: height, Pixels: make([]uint8, int(pixels))}, nil
}

func (mask Mask) validate() error {
	pixels, ok := checkedPixels(mask.Width, mask.Height)
	if !ok || pixels != int64(len(mask.Pixels)) {
		return ErrInvalidImage
	}
	for _, value := range mask.Pixels {
		if value > 1 {
			return ErrInvalidImage
		}
	}
	return nil
}

// At reports whether x,y is foreground. Out-of-range coordinates are false.
func (mask Mask) At(x, y int) bool {
	if x < 0 || y < 0 || x >= mask.Width || y >= mask.Height {
		return false
	}
	index := y*mask.Width + x
	return index >= 0 && index < len(mask.Pixels) && mask.Pixels[index] != 0
}

// Set changes a pixel and returns false for out-of-range coordinates.
func (mask Mask) Set(x, y int, foreground bool) bool {
	pixels, ok := checkedPixels(mask.Width, mask.Height)
	if !ok || pixels != int64(len(mask.Pixels)) || x < 0 || y < 0 || x >= mask.Width || y >= mask.Height {
		return false
	}
	value := uint8(0)
	if foreground {
		value = 1
	}
	mask.Pixels[y*mask.Width+x] = value
	return true
}

// PreprocessResult contains both the distance-thresholded mask and a cleaned
// mask. Keeping Raw permits deterministic alternative segmentation strategies
// without silently discarding evidence.
type PreprocessResult struct {
	Raw        Mask
	Clean      Mask
	Background color.NRGBA
}

// PreprocessImage estimates the background from all border pixels, creates a
// foreground mask by RGB Euclidean distance, and removes configured noise
// components. It does not resize or mutate the source image.
func PreprocessImage(source image.Image, config PreprocessConfig) (PreprocessResult, error) {
	if source == nil {
		return PreprocessResult{}, ErrInvalidImage
	}
	if err := config.validate(); err != nil {
		return PreprocessResult{}, err
	}
	bounds := source.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	raw, err := NewMask(width, height)
	if err != nil {
		return PreprocessResult{}, err
	}
	background := borderMedian(source)
	thresholdSquared := int64(config.BackgroundDistance * config.BackgroundDistance)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			pixel := color.NRGBAModel.Convert(source.At(bounds.Min.X+x, bounds.Min.Y+y)).(color.NRGBA)
			if pixel.A == 0 {
				continue
			}
			dr := int64(int(pixel.R) - int(background.R))
			dg := int64(int(pixel.G) - int(background.G))
			db := int64(int(pixel.B) - int(background.B))
			if dr*dr+dg*dg+db*db >= thresholdSquared {
				raw.Pixels[y*width+x] = 1
			}
		}
	}
	clean := removeNoise(raw, config)
	return PreprocessResult{Raw: raw, Clean: clean, Background: background}, nil
}

func borderMedian(source image.Image) color.NRGBA {
	bounds := source.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	red := make([]uint8, 0, 2*(width+height))
	green := make([]uint8, 0, cap(red))
	blue := make([]uint8, 0, cap(red))
	appendPixel := func(x, y int) {
		pixel := color.NRGBAModel.Convert(source.At(x, y)).(color.NRGBA)
		if pixel.A == 0 {
			pixel = color.NRGBA{R: 255, G: 255, B: 255, A: 255}
		}
		red = append(red, pixel.R)
		green = append(green, pixel.G)
		blue = append(blue, pixel.B)
	}
	for x := bounds.Min.X; x < bounds.Max.X; x++ {
		appendPixel(x, bounds.Min.Y)
		if height > 1 {
			appendPixel(x, bounds.Max.Y-1)
		}
	}
	for y := bounds.Min.Y + 1; y < bounds.Max.Y-1; y++ {
		appendPixel(bounds.Min.X, y)
		if width > 1 {
			appendPixel(bounds.Max.X-1, y)
		}
	}
	sort.Slice(red, func(i, j int) bool { return red[i] < red[j] })
	sort.Slice(green, func(i, j int) bool { return green[i] < green[j] })
	sort.Slice(blue, func(i, j int) bool { return blue[i] < blue[j] })
	middle := len(red) / 2
	return color.NRGBA{R: red[middle], G: green[middle], B: blue[middle], A: 255}
}

type component struct {
	pixels []int
	box    image.Rectangle
}

func components(mask Mask) []component {
	visited := make([]bool, len(mask.Pixels))
	queue := make([]int, 0, 64)
	result := make([]component, 0)
	for start, value := range mask.Pixels {
		if value == 0 || visited[start] {
			continue
		}
		visited[start] = true
		queue = append(queue[:0], start)
		entry := component{box: image.Rectangle{Min: image.Pt(mask.Width, mask.Height)}}
		for len(queue) > 0 {
			index := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			entry.pixels = append(entry.pixels, index)
			x, y := index%mask.Width, index/mask.Width
			if x < entry.box.Min.X {
				entry.box.Min.X = x
			}
			if y < entry.box.Min.Y {
				entry.box.Min.Y = y
			}
			if x+1 > entry.box.Max.X {
				entry.box.Max.X = x + 1
			}
			if y+1 > entry.box.Max.Y {
				entry.box.Max.Y = y + 1
			}
			for dy := -1; dy <= 1; dy++ {
				for dx := -1; dx <= 1; dx++ {
					if dx == 0 && dy == 0 {
						continue
					}
					nx, ny := x+dx, y+dy
					if nx < 0 || ny < 0 || nx >= mask.Width || ny >= mask.Height {
						continue
					}
					next := ny*mask.Width + nx
					if mask.Pixels[next] != 0 && !visited[next] {
						visited[next] = true
						queue = append(queue, next)
					}
				}
			}
		}
		result = append(result, entry)
	}
	return result
}

func removeNoise(raw Mask, config PreprocessConfig) Mask {
	clean := Mask{Width: raw.Width, Height: raw.Height, Pixels: make([]uint8, len(raw.Pixels))}
	for _, entry := range components(raw) {
		width, height := entry.box.Dx(), entry.box.Dy()
		short, long := width, height
		if short > long {
			short, long = long, short
		}
		line := config.MaxLineThickness > 0 && short <= config.MaxLineThickness &&
			float64(long)/float64(max(short, 1)) >= config.MinLineAspectRatio
		// A diagonal one-pixel stroke has a nearly square bounding box, so
		// aspect ratio alone cannot identify it. Treat only components that
		// span a substantial fraction of both axes and whose area is close to
		// a thin diagonal as line noise. Character-sized strokes are retained.
		diagonalLength := math.Hypot(float64(width), float64(height))
		diagonal := config.MaxLineThickness > 0 && width*2 >= raw.Width && height*2 >= raw.Height &&
			float64(len(entry.pixels)) <= diagonalLength*(float64(config.MaxLineThickness)+0.75)
		line = line || diagonal
		if len(entry.pixels) < config.MinComponentPixels || line {
			continue
		}
		for _, index := range entry.pixels {
			clean.Pixels[index] = 1
		}
	}
	return clean
}

func maskBounds(mask Mask) (image.Rectangle, error) {
	if err := mask.validate(); err != nil {
		return image.Rectangle{}, err
	}
	box := image.Rectangle{Min: image.Pt(mask.Width, mask.Height)}
	found := false
	for index, value := range mask.Pixels {
		if value == 0 {
			continue
		}
		found = true
		x, y := index%mask.Width, index/mask.Width
		if x < box.Min.X {
			box.Min.X = x
		}
		if y < box.Min.Y {
			box.Min.Y = y
		}
		if x+1 > box.Max.X {
			box.Max.X = x + 1
		}
		if y+1 > box.Max.Y {
			box.Max.Y = y + 1
		}
	}
	if !found {
		return image.Rectangle{}, fmt.Errorf("%w: no foreground pixels", ErrInvalidImage)
	}
	return box, nil
}
