//go:build windows

package rules

import (
	"fmt"
	"slices"
	"strings"

	"splitlink/internal/config"
	"splitlink/internal/protect"
)

// ProtectedList is SplitLink's own list with the user's changes.
func ProtectedList(shipped *protect.List, cfg *config.Config) *protect.List {
	return shipped.With(cfg.Protected.Add, cfg.Protected.Remove)
}

// Protect puts a program (file name or full path) on the protected list.
// It reports false if it was there already.
func Protect(shipped *protect.List, cfg *config.Config, entry string) (bool, error) {
	entry = strings.TrimSpace(entry)
	if err := config.CheckMatch(entry); err != nil {
		return false, err
	}
	if contains(ProtectedList(shipped, cfg).Programs, entry) {
		return false, nil
	}
	if contains(cfg.Protected.Remove, entry) { // back on SplitLink's own list
		cfg.Protected.Remove = without(cfg.Protected.Remove, entry)
		return true, nil
	}
	cfg.Protected.Add = append(cfg.Protected.Add, entry)
	return true, nil
}

// Unprotect takes a program off the protected list. ours is true if the
// entry was one of SplitLink's own.
func Unprotect(shipped *protect.List, cfg *config.Config, entry string) (ours bool, err error) {
	entry = strings.TrimSpace(entry)
	switch {
	case contains(cfg.Protected.Add, entry):
		cfg.Protected.Add = without(cfg.Protected.Add, entry)
		return false, nil
	case contains(shipped.With(nil, cfg.Protected.Remove).Programs, entry):
		cfg.Protected.Remove = append(cfg.Protected.Remove, entry)
		return true, nil
	}
	return false, fmt.Errorf("%s is not on the protected list", entry)
}

func contains(list []string, s string) bool {
	return slices.ContainsFunc(list, func(e string) bool { return strings.EqualFold(e, s) })
}

func without(list []string, s string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(e string) bool { return strings.EqualFold(e, s) })
}
