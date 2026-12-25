//go:build windows

// Package appinfo reads a program's name and icon out of its file, to show
// it the way the user knows it. Nothing is run.
package appinfo

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	gdi32   = windows.NewLazySystemDLL("gdi32.dll")
	extract = user32.NewProc("PrivateExtractIconsW")
	destroy = user32.NewProc("DestroyIcon")
	info    = user32.NewProc("GetIconInfo")
	getDC   = user32.NewProc("GetDC")
	freeDC  = user32.NewProc("ReleaseDC")
	diBits  = gdi32.NewProc("GetDIBits")
	del     = gdi32.NewProc("DeleteObject")
)

// Name is what the program calls itself, such as "Google Chrome", or its
// file name without .exe.
func Name(path string) string {
	base := filepath.Base(path)
	base = base[:len(base)-len(filepath.Ext(base))]
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return base
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return base
	}
	var langs *[2]uint16
	var n uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&langs), &n); err != nil || n < 4 {
		return base
	}
	lang := *langs
	for _, key := range []string{"FileDescription", "ProductName"} {
		var s *uint16
		at := `\StringFileInfo\` + hex4(lang[0]) + hex4(lang[1]) + `\` + key
		if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), at, unsafe.Pointer(&s), &n); err != nil || n < 2 {
			continue
		}
		name := strings.TrimSpace(windows.UTF16ToString(unsafe.Slice(s, n)))
		if name != "" && len(name) <= 60 {
			return name
		}
	}
	return base
}

func hex4(v uint16) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[v>>12], digits[v>>8&15], digits[v>>4&15], digits[v&15]})
}

type iconInfo struct {
	icon             uint32
	hotX, hotY       uint32
	maskBmp, colorBm windows.Handle
}

type bitmapInfo struct {
	size           uint32
	width, height  int32
	planes, bits   uint16
	compression    uint32
	imageSize      uint32
	xPels, yPels   int32
	used, relevant uint32
	colors         [2]uint32
}

// Icon returns the program's icon as a PNG of size x size pixels.
func Icon(path string, size int) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	var id uint32
	n, _, _ := extract.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(size), uintptr(size),
		uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&id)), 1, 0)
	if n == 0 || n == 0xFFFFFFFF || h == 0 {
		return nil, errors.New("the program has no icon")
	}
	defer destroy.Call(uintptr(h))
	var ii iconInfo
	if ok, _, err := info.Call(uintptr(h), uintptr(unsafe.Pointer(&ii))); ok == 0 {
		return nil, err
	}
	defer del.Call(uintptr(ii.maskBmp))
	if ii.colorBm == 0 {
		return nil, errors.New("the icon has no colours")
	}
	defer del.Call(uintptr(ii.colorBm))
	pixels, err := bits(ii.colorBm, size)
	if err != nil {
		return nil, err
	}
	solid := true
	for i := 3; i < len(pixels); i += 4 {
		if pixels[i] != 0 {
			solid = false
			break
		}
	}
	var mask []byte
	if solid { // an old icon: the mask says what is transparent
		if mask, err = bits(ii.maskBmp, size); err != nil {
			return nil, err
		}
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for i := 0; i < len(pixels); i += 4 {
		a := pixels[i+3]
		if solid && mask[i] == 0 {
			a = 255
		}
		img.SetNRGBA(i/4%size, i/4/size, color.NRGBA{R: pixels[i+2], G: pixels[i+1], B: pixels[i], A: a})
	}
	var out bytes.Buffer
	err = png.Encode(&out, img)
	return out.Bytes(), err
}

// bits reads a bitmap as rows of BGRA from the top.
func bits(bmp windows.Handle, size int) ([]byte, error) {
	dc, _, _ := getDC.Call(0)
	defer freeDC.Call(0, dc)
	bi := bitmapInfo{size: 40, width: int32(size), height: -int32(size), planes: 1, bits: 32}
	out := make([]byte, size*size*4)
	n, _, _ := diBits.Call(dc, uintptr(bmp), 0, uintptr(size), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&bi)), 0)
	if int(n) != size {
		return nil, errors.New("the icon cannot be read")
	}
	return out, nil
}
