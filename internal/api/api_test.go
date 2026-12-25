package api

import (
	"reflect"
	"strings"
	"testing"
)

func TestRequests(t *testing.T) {
	for line, want := range map[string]string{ // "" is fine
		`{"cmd":"status"}`: "",
		`{"cmd":"switch","apps":["Discord","My App"],"route":"WiFi"}`:                       "",
		`{"cmd":"addApp","app":"X","program":"C:\\Users\\*\\X\\x.exe","onDrop":"fallback"}`: "",
		`{"cmd":"import","rules":"{\n}","networks":{"WiFi":"Wi-Fi 2"},"replace":true}`:      "",
		`{"cmd":"nameNetwork","network":"Ethernet"}`:                                        "",
		`{"cmd":"switch","apps":["a"],"route":"block","temporary":true}`:                    "",
		`{"cmd":"onDrop","app":"a","onDrop":"block","temporary":true}`:                      "onDrop does not take temporary",
		`{"cmd":"events","after":12,"waitMs":30000}`:                                        "",
		``:                                                    "not a valid request",
		`status`:                                              "not a valid request",
		`{"cmd":"status"} {"cmd":"stop"}`:                     "extra text",
		`{"cmd":"run"}`:                                       `no command "run"`,
		`{"cmd":""}`:                                          "no command",
		`{"cmd":"status","exec":"calc.exe"}`:                  "unknown field",
		`{"cmd":"status","program":"calc.exe"}`:               "status does not take program",
		`{"cmd":"stop","replace":true}`:                       "stop does not take replace",
		`{"cmd":"switch","route":"WiFi"}`:                     "switch needs apps",
		`{"cmd":"switch","apps":[],"route":"WiFi"}`:           "switch needs apps",
		`{"cmd":"switch","apps":["a"]}`:                       "switch needs route",
		`{"cmd":"switch","apps":["a\nb"],"route":"WiFi"}`:     "not allowed",
		`{"cmd":"setDefault","network":"a\u0000b"}`:           "not allowed",
		`{"cmd":"import","rules":"{}","networks":{"a":"\t"}}`: "not allowed",
		`{"cmd":"events","waitMs":30001}`:                     "waitMs",
		`{"cmd":"events","waitMs":-1}`:                        "waitMs",
		`{"cmd":"events","after":-1}`:                         "not a valid request",
		`{"cmd":"protect","program":"` + strings.Repeat("a", 2000) + `"}`:                 "too long",
		`{"cmd":"switch","apps":["a"` + strings.Repeat(`,"a"`, 300) + `],"route":"WiFi"}`: "too many",
	} {
		_, err := ParseRequest([]byte(line))
		switch {
		case want == "" && err != nil:
			t.Errorf("%.80s: %v", line, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%.80s: got %v, want %q", line, err, want)
		}
	}
}

// Every field of the table must exist, or a command could not be used.
func TestCommandTable(t *testing.T) {
	fields := reflect.TypeFor[Request]()
	for cmd, spec := range commands {
		for _, f := range strings.Fields(spec) {
			if _, ok := fields.FieldByName(strings.TrimSuffix(f, "*")); !ok {
				t.Errorf("%s: no field %s", cmd, f)
			}
		}
	}
}
