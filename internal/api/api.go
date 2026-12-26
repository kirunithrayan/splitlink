// Package api is what the SplitLink app and the service say to each other:
// one request and one answer per connection, each a line of JSON. The
// commands are a fixed list, and nothing in a request is ever run or
// opened as a file: an app to manage is only compared with the programs
// that run.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxLine is the longest request or answer.
const MaxLine = 4 << 20

// The commands.
const (
	CmdStatus       = "status"       // where everything goes now
	CmdEvents       = "events"       // what happened after a given event
	CmdStart        = "start"        // use the rules
	CmdStop         = "stop"         // put everything back and change nothing
	CmdSwitch       = "switch"       // move apps to a route, and save it
	CmdOnDrop       = "onDrop"       // what happens when an app's network drops
	CmdAddApp       = "addApp"       // manage an app
	CmdRemoveApp    = "removeApp"    // stop managing it
	CmdProtected    = "protected"    // which programs are protected
	CmdProtect      = "protect"      // put a program on the protected list
	CmdUnprotect    = "unprotect"    // take it off
	CmdSetDefault   = "setDefault"   // choose the default network
	CmdClearDefault = "clearDefault" // let Windows choose it again
	CmdNameNetwork  = "nameNetwork"  // set or remove a nickname
	CmdExport       = "export"       // the rules, for another PC
	CmdImport       = "import"       // take over such rules
	CmdCheckRules   = "checkRules"   // is the rules file fine?
)

// Request is one command. Each command allows only its own fields.
type Request struct {
	Cmd     string   `json:"cmd"`
	App     string   `json:"app,omitempty"`
	Apps    []string `json:"apps,omitempty"`
	Program string   `json:"program,omitempty"` // file name or full path
	Network string   `json:"network,omitempty"` // nickname, adapter name, index or GUID
	Route   string   `json:"route,omitempty"`   // default, block or a network
	OnDrop  string   `json:"onDrop,omitempty"`  // block or fallback
	// Temporary: the saved rule stays, and is used again once the app has
	// been closed.
	Temporary bool   `json:"temporary,omitempty"`
	Nickname  string `json:"nickname,omitempty"` // "" removes it
	// Rules is the content of an exported file, never a path.
	Rules string `json:"rules,omitempty"`
	// Networks renames networks in Rules: the name there -> the name here.
	Networks map[string]string `json:"networks,omitempty"`
	Replace  bool              `json:"replace,omitempty"`
	After    uint64            `json:"after,omitempty"`
	WaitMs   int               `json:"waitMs,omitempty"` // wait this long for an event
}

// commands lists each command's fields; a field with * must be given.
var commands = map[string]string{
	CmdStatus: "", CmdStart: "", CmdStop: "", CmdClearDefault: "", CmdExport: "", CmdCheckRules: "",
	CmdProtected:   "",
	CmdEvents:      "After WaitMs",
	CmdSwitch:      "Apps* Route* Temporary",
	CmdOnDrop:      "App* OnDrop*",
	CmdAddApp:      "App* Program* Route OnDrop",
	CmdRemoveApp:   "App*",
	CmdProtect:     "Program*",
	CmdUnprotect:   "Program*",
	CmdSetDefault:  "Network*",
	CmdNameNetwork: "Network* Nickname",
	CmdImport:      "Rules* Networks Replace",
}

const (
	maxText   = 1024 // a path with wildcards; everything else is far shorter
	maxApps   = 200
	maxWaitMs = 30000
)

// ParseRequest reads one request and checks all of it.
func ParseRequest(line []byte) (Request, error) {
	var r Request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("not a valid request: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return r, errors.New("not a valid request: extra text")
	}
	return r, r.Validate()
}

// Validate checks that a request has exactly the fields its command allows,
// and that they hold nothing odd. What the values mean is checked when the
// command is carried out.
func (r Request) Validate() error {
	spec, ok := commands[r.Cmd]
	if !ok {
		return fmt.Errorf("there is no command %q", short(r.Cmd))
	}
	allowed := strings.Fields(spec)
	v := reflect.ValueOf(r)
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		given := !v.Field(i).IsZero()
		switch {
		case name == "Cmd":
		case slices.Contains(allowed, name+"*"):
			if !given || v.Field(i).Kind() == reflect.Slice && v.Field(i).Len() == 0 {
				return fmt.Errorf("%s needs %s", r.Cmd, strings.ToLower(name))
			}
		case given && !slices.Contains(allowed, name):
			return fmt.Errorf("%s does not take %s", r.Cmd, strings.ToLower(name))
		}
	}
	texts := append([]string{r.App, r.Program, r.Network, r.Route, r.OnDrop, r.Nickname}, r.Apps...)
	for from, to := range r.Networks {
		texts = append(texts, from, to)
	}
	for _, s := range texts {
		if err := checkText(s); err != nil {
			return err
		}
	}
	switch {
	case len(r.Apps) > maxApps || len(r.Networks) > maxApps:
		return errors.New("too many names in one request")
	case r.WaitMs < 0 || r.WaitMs > maxWaitMs:
		return fmt.Errorf("waitMs must be from 0 to %d", maxWaitMs)
	case !utf8.ValidString(r.Rules):
		return errors.New("the rules are not text")
	}
	return nil
}

func checkText(s string) error {
	if len(s) > maxText {
		return fmt.Errorf("%q is too long", short(s))
	}
	if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return fmt.Errorf("%q has characters that are not allowed", short(s))
	}
	return nil
}

func short(s string) string {
	if len(s) > 60 {
		return strings.ToValidUTF8(s[:60], "") + "..."
	}
	return s
}

// Codes tell a program which error it got.
const (
	CodeBadRequest  = "bad-request"
	CodeProtected   = "protected"    // the app only follows the default network
	CodeNetworkDown = "network-down" // nothing was changed
	CodeUnknown     = "unknown"      // no such app or network
	CodeRulesFile   = "rules-file"   // the file has a mistake in it
	CodeFailed      = "failed"
)

// Error is a refused or failed command.
type Error struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

func (e *Error) Error() string { return e.Text }

// Response is the answer to one request. Only the fields that belong to
// the command are filled in.
type Response struct {
	Error *Error `json:"error,omitempty"`
	// Notes are things the user should know, in words.
	Notes []string `json:"notes,omitempty"`

	Status *Status `json:"status,omitempty"`
	Events []Event `json:"events,omitempty"`
	Moves  []Move  `json:"moves,omitempty"` // switch: one per app
	App    *App    `json:"app,omitempty"`   // addApp, onDrop
	// Found are the copies of an added program that were found; Missing is
	// true if there was none.
	Found   []string `json:"found,omitempty"`
	Missing bool     `json:"missing,omitempty"`
	// Affected are apps whose rules are not used any more (protect).
	Affected []string `json:"affected,omitempty"`
	// Unchanged means that it was like that already.
	Unchanged  bool        `json:"unchanged,omitempty"`
	Shipped    bool        `json:"shipped,omitempty"`    // unprotect: it is on SplitLink's own list
	Protection *Protection `json:"protection,omitempty"` // protected
	Network    *Network    `json:"network,omitempty"`
	Rules      string      `json:"rules,omitempty"`     // export
	RulesFile  string      `json:"rulesFile,omitempty"` // checkRules
	Count      int         `json:"count,omitempty"`     // export, checkRules: how many rules
	Imported   *Imported   `json:"imported,omitempty"`
}

// Protection is the protected list and what the user changed about it.
type Protection struct {
	Shipped []string `json:"shipped"` // SplitLink's own list
	Added   []string `json:"added"`   // by the user
	Removed []string `json:"removed"` // of SplitLink's own, by the user
	// AntiCheats are those looked for in a program's folder.
	AntiCheats []string `json:"antiCheats"`
	// Running are the protected programs and anti-cheats running now.
	Running []string `json:"running"`
}

// Move is what a switch did to one app.
type Move struct {
	App string `json:"app"`
	// Now is where its traffic goes now.
	Now       string `json:"now,omitempty"`
	Unchanged bool   `json:"unchanged,omitempty"`
	TCP       int    `json:"tcpClosed,omitempty"`
	UDP       int    `json:"udpMoved,omitempty"`
	Error     *Error `json:"error,omitempty"`
}

// Imported says what an import did.
type Imported struct {
	Added     []string `json:"added,omitempty"`
	Changed   []string `json:"changed,omitempty"`
	Same      []string `json:"same,omitempty"`
	Removed   []string `json:"removed,omitempty"`
	Protected []string `json:"protected,omitempty"`
	// Refused apps are protected here: app -> why.
	Refused map[string]string `json:"refused,omitempty"`
}

// Kinds of events about a network, whether or not an app is on it.
const (
	EventNetworkLost     = "network-lost"
	EventNetworkReturned = "network-returned"
)

// EventRestart is the redirector's restart after an app was added or
// removed, which interrupts the other managed apps.
const EventRestart = "restart"

// Event is something the user should hear about.
type Event struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	// Kind is the engine's kind of event, or "info", "warning", "error",
	// "protected", EventNetworkLost, EventNetworkReturned or "connection"
	// (one refused or failed connection).
	Kind    string `json:"kind"`
	App     string `json:"app,omitempty"`
	Network string `json:"network,omitempty"` // GUID
	Text    string `json:"text"`
}

// Status is everything the app shows.
type Status struct {
	Version string    `json:"version"`
	PID     int       `json:"pid"`
	Since   time.Time `json:"since"`
	// Paused: the user stopped routing. Problem: why the rules are not
	// used although they should be.
	Paused  bool   `json:"paused,omitempty"`
	Problem string `json:"problem,omitempty"`
	// Held: managed apps are blocked for the moment, because the
	// redirector does not run.
	Held bool `json:"held,omitempty"`
	// Unseen is the network Windows uses now, if the redirector does not
	// notice it. Managed apps are blocked on it.
	Unseen       string    `json:"unseen,omitempty"`
	RulesFile    string    `json:"rulesFile"`
	RulesMistake string    `json:"rulesMistake,omitempty"`
	Default      Default   `json:"default"`
	Networks     []Network `json:"networks"`
	Apps         []App     `json:"apps"`
}

// Default is the default network.
type Default struct {
	// Chosen is the network the user chose, "" if Windows chooses. Waiting
	// means that it is not connected.
	Chosen  string `json:"chosen,omitempty"`
	Waiting bool   `json:"waiting,omitempty"`
	// IPv4 and IPv6 are the networks Windows uses now for programs without
	// a rule.
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// Network is one network that is connected or was seen before.
type Network struct {
	GUID      string `json:"guid"`
	Name      string `json:"name"` // its nickname, or the adapter's name
	Nickname  string `json:"nickname,omitempty"`
	Adapter   string `json:"adapter"`
	Type      string `json:"type,omitempty"`
	Connected bool   `json:"connected"`
	IPv4      string `json:"ipv4,omitempty"`
	Default   bool   `json:"default,omitempty"`
}

// App is one managed app.
type App struct {
	Name    string `json:"name"`
	Program string `json:"program"`
	// FoundAt are the files the rule covers now, if Program is only a file
	// name or has wildcards.
	FoundAt []string `json:"foundAt,omitempty"`
	Port    uint16   `json:"port"`
	// Route is what is saved: "default", "block" or a GUID; RouteName words
	// it. Now is where the traffic really goes, "" if routing does not run.
	Route     string `json:"route"`
	RouteName string `json:"routeName"`
	OnDrop    string `json:"onDrop"`
	Now       string `json:"now,omitempty"`
	// Temporary is the route used until the app is closed, "" if it is the
	// saved one. TemporaryName words it.
	Temporary     string `json:"temporary,omitempty"`
	TemporaryName string `json:"temporaryName,omitempty"`
	// Protected says why the rule is not used. NotFound: the program is not
	// where the rule says, or was not seen yet. Waiting: its saved network
	// was not connected when it was to be moved there.
	Protected string `json:"protected,omitempty"`
	NotFound  bool   `json:"notFound,omitempty"`
	Waiting   bool   `json:"waiting,omitempty"`
	TCP       int    `json:"tcp"`
	UDP       int    `json:"udp"`
	TCPDown   int64  `json:"tcpDown"`
	TCPUp     int64  `json:"tcpUp"`
	UDPDown   int64  `json:"udpDown"`
	UDPUp     int64  `json:"udpUp"`
}
