// Package brand draws SplitLink's icon: two network lines and the stop
// where an app changes between them.
package brand

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
)

// Version is SplitLink's version.
const Version = "0.7.0"

// Mark says which icon to draw.
type Mark int

const (
	On      Mark = iota // routing
	Off                 // routing is stopped
	Trouble             // apps are not routed although they should be
)

var (
	amber = color.NRGBA{0xF2, 0xA1, 0x1B, 0xFF}
	blue  = color.NRGBA{0x2E, 0x83, 0xF0, 0xFF}
	grey  = color.NRGBA{0x8A, 0x97, 0xA4, 0xFF}
	ink   = color.NRGBA{0x15, 0x20, 0x2B, 0xFF}
	white = color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}
	red   = color.NRGBA{0xE0, 0x3B, 0x2F, 0xFF}
)

// bar is a rectangle with round ends, on a field of 16 x 16.
type bar struct {
	x0, y0, x1, y1, r float64
	c                 color.NRGBA
}

func (b bar) has(x, y float64) bool {
	dx := math.Max(math.Max(b.x0+b.r-x, x-(b.x1-b.r)), 0)
	dy := math.Max(math.Max(b.y0+b.r-y, y-(b.y1-b.r)), 0)
	return dx*dx+dy*dy <= b.r*b.r
}

// Draw returns the icon, size x size pixels.
func Draw(size int, m Mark) *image.NRGBA {
	top, bottom := amber, blue
	if m == Off {
		top, bottom = grey, grey
	}
	bars := []bar{
		{0, 2.5, 16, 6.5, 1.5, top},
		{0, 9.5, 16, 13.5, 1.5, bottom},
		{4.75, 1, 11.25, 15, 3.25, ink},
		{6.25, 2.5, 9.75, 13.5, 1.75, white},
	}
	if m == Trouble {
		bars = append(bars, bar{9, 9, 16, 16, 3.5, white}, bar{10, 10, 15.5, 15.5, 2.75, red})
	}
	const fine = 6 // samples per pixel and direction
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for py := range size {
		for px := range size {
			var r, g, b, a float64
			for s := range fine * fine {
				x := (float64(px) + (float64(s%fine)+.5)/fine) * 16 / float64(size)
				y := (float64(py) + (float64(s/fine)+.5)/fine) * 16 / float64(size)
				for i := len(bars) - 1; i >= 0; i-- {
					if c := bars[i].c; bars[i].has(x, y) {
						r, g, b, a = r+float64(c.R), g+float64(c.G), b+float64(c.B), a+1
						break
					}
				}
			}
			if a > 0 {
				img.SetNRGBA(px, py, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(math.Round(a * 255 / (fine * fine)))})
			}
		}
	}
	return img
}

// PNG returns Draw's icon as a file.
func PNG(size int, m Mark) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, Draw(size, m)); err != nil {
		panic(err) // a buffer takes everything
	}
	return b.Bytes()
}
