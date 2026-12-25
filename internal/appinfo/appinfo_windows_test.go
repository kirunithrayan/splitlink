//go:build windows

package appinfo

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestNameAndIcon(t *testing.T) {
	notepad := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	if n := Name(notepad); n == "" || n == "notepad" {
		t.Errorf("name %q does not come from the file", n)
	}
	b, err := Icon(notepad, 48)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil || img.Bounds().Dx() != 48 {
		t.Fatalf("%v, %v", err, img.Bounds())
	}
	clear, solid := 0, 0
	for y := range 48 {
		for x := range 48 {
			if _, _, _, a := img.At(x, y).RGBA(); a == 0 {
				clear++
			} else if a == 0xffff {
				solid++
			}
		}
	}
	if clear == 0 || solid == 0 {
		t.Errorf("%d clear and %d solid pixels: the transparency is lost", clear, solid)
	}

	other := filepath.Join(t.TempDir(), "My Tool.exe")
	os.WriteFile(other, []byte("MZ"), 0o644)
	if n := Name(other); n != "My Tool" {
		t.Errorf("name %q", n)
	}
	if _, err := Icon(other, 48); err == nil {
		t.Error("an icon out of nothing")
	}
	if n := Name(`C:\nowhere\x.exe`); n != "x" {
		t.Errorf("name %q", n)
	}
}
