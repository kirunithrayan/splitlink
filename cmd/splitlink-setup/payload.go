//go:build windows && payload

package main

import _ "embed"

// The program as a zip file, made by tools/build.
//
//go:embed payload/program.zip
var payload []byte
