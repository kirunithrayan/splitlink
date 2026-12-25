package main

import (
	"fmt"
	"os"

	"splitlink/internal/winpolicy"
)

// cmdSetup applies (or undoes) the system-wide prerequisite: Windows must
// keep several internet connections up at once. The original value is
// recorded in system-changes.json before the first change.
func cmdSetup(args []string) int {
	mode := "apply"
	if len(args) == 1 && (args[0] == "--undo" || args[0] == "--status") {
		mode = args[0][2:]
	} else if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "usage: splitlink setup [--status | --undo]")
		return 2
	}
	home := homeDir()
	if withService() {
		home = instance().DataDir()
	}
	rec, err := winpolicy.LoadChanges(home)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	cur, err := winpolicy.ReadMinimize()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("Windows policy HKLM\\%s\\%s\n", winpolicy.WCMKey, winpolicy.WCMValue)
	fmt.Println("  now:", cur.Describe())
	if r := rec.WCMMinimizeConnections; r != nil {
		fmt.Printf("  original (recorded %s): %s\n", r.SavedAt.Format("2006-01-02 15:04"), r.Original.Describe())
	}

	switch mode {
	case "status":
		return 0

	case "apply":
		if cur.ValueExists && cur.Value == winpolicy.AllowSimultaneous {
			fmt.Println("Already set: Windows keeps all connections up. Nothing to do.")
			return 0
		}
		if !needAdmin("Changing this Windows policy") {
			return 1
		}
		if _, err := winpolicy.Apply(home); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Println("  the original value is recorded in", home+`\`+winpolicy.ChangesFile)
		fmt.Println("  set to: 0 = allow simultaneous connections (verified by reading it back)")
		fmt.Println("Windows should now keep WiFi connected alongside the phone tether. Undo with: splitlink setup --undo")
		return 0

	case "undo":
		if rec.WCMMinimizeConnections == nil {
			fmt.Println("SplitLink has no recorded change to undo.")
			return 0
		}
		if !needAdmin("Undoing this Windows policy change") {
			return 1
		}
		after, _, err := winpolicy.Undo(home)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Println("  restored to:", after.Describe(), "(verified)")
		return 0
	}
	return 2
}
