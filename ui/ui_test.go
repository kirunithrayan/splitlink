//go:build windows

package ui

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"splitlink/internal/api"
	"splitlink/internal/desktop"
)

// The window's TypeScript names every field by hand. A field renamed in Go
// must not silently become undefined there.
func TestTypesMatch(t *testing.T) {
	b, err := os.ReadFile("src/api.ts")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	for name, v := range map[string]any{
		"Request": api.Request{}, "Response": api.Response{}, "Status": api.Status{}, "Default": api.Default{}, "Network": api.Network{},
		"App": api.App{}, "Event": api.Event{}, "Move": api.Move{}, "Imported": api.Imported{}, "Protection": api.Protection{}, "ApiError": api.Error{},
		"Program": desktop.Program{},
	} {
		block := regexp.MustCompile(`(?s)export interface ` + name + ` \{(.*?)\}\n`).FindStringSubmatch(src)
		if block == nil {
			t.Errorf("%s is not in api.ts", name)
			continue
		}
		there := map[string]bool{}
		for _, m := range regexp.MustCompile(`(\w+)\??:`).FindAllStringSubmatch(block[1], -1) {
			there[m[1]] = true
		}
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if !there[tag] {
				t.Errorf("%s.%s is not in api.ts", name, tag)
			}
			delete(there, tag)
		}
		for extra := range there {
			t.Errorf("%s.%s is in api.ts but not in Go", name, extra)
		}
	}
}
