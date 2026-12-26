package config

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// storeApp is the folder of a Microsoft Store app: its name, version,
	// kind of processor, resources and publisher.
	storeApp = regexp.MustCompile(`^(.+)_\d+(?:\.\d+){3}_([^_]*_[^_]*_[a-z0-9]{13})$`)
	// versioned is a folder's name up to and with a version number.
	versioned = regexp.MustCompile(`(?i)^(.*?)(?:\bv)?\d+(?:\.\d+)+`)
	// onlyVersion is a folder named by a version and nothing else.
	onlyVersion = regexp.MustCompile(`(?i)^v?\d+(?:\.\d+)+(?:[-+_. ]?(?:alpha|beta|pre|preview|dev|nightly|canary|build|rc|a|b)?[-_. ]?\d*)*$`)
	checksum    = regexp.MustCompile(`(?i)^[0-9a-f]{8,64}$`)
)

// AnyVersion returns a match for the program at path that also covers its
// other versions: the part of a folder's name that changes with an update is
// left open. Many apps, and all from the Microsoft Store, are in such a
// folder, and a rule for one version would end with the next update. The path
// itself is returned if it has no such part, or wildcards of its own.
func AnyVersion(path string) string {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "*?") {
		return path
	}
	parts := strings.Split(path, `\`)
	opened := false
	for i := 1; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i-1], "Users") {
			continue // somebody's name
		}
		open := anyVersion(parts[i], opened)
		if open == parts[i] {
			continue
		}
		was := parts[i]
		parts[i] = open
		if CheckApp(strings.Join(parts, `\`)) != nil {
			parts[i] = was // too many programs could match
			continue
		}
		opened = true
	}
	return strings.Join(parts, `\`)
}

// anyVersion opens one folder's name. below says that it is in a folder named
// by a version; a checksum there belongs to that version.
func anyVersion(name string, below bool) string {
	if m := storeApp.FindStringSubmatch(name); m != nil {
		return m[1] + "_*_" + m[2]
	}
	if onlyVersion.MatchString(name) ||
		below && checksum.MatchString(name) && strings.ContainsAny(name, "0123456789") && strings.ContainsAny(strings.ToLower(name), "abcdef") {
		return "*"
	}
	// What stays must still say which program it is.
	if m := versioned.FindStringSubmatch(name); m != nil && len(strings.Trim(m[1], " -_.")) >= 2 {
		return m[1] + "*"
	}
	return name
}
