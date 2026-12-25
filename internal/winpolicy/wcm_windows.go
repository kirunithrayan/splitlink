//go:build windows

package winpolicy

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows/registry"
)

// ReadMinimize reads the policy from HKLM.
func ReadMinimize() (MinimizeState, error) {
	var s MinimizeState
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, WCMKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer k.Close()
	s.KeyExists = true
	v, typ, err := k.GetIntegerValue(WCMValue)
	if errors.Is(err, registry.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("read %s: %w", WCMValue, err)
	}
	if typ != registry.DWORD {
		return s, fmt.Errorf("%s has unexpected type %d", WCMValue, typ)
	}
	s.ValueExists, s.Value = true, uint32(v)
	return s, nil
}

// SetMinimize writes the policy value (needs administrator rights).
func SetMinimize(v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, WCMKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKLM\\%s: %w", WCMKey, err)
	}
	defer k.Close()
	return k.SetDWordValue(WCMValue, v)
}

// RestoreMinimize puts the policy back to a recorded original: the value is
// rewritten or deleted, and the key is removed if SplitLink created it and
// it is now empty.
func RestoreMinimize(o MinimizeState) error {
	if o.ValueExists {
		return SetMinimize(o.Value)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, WCMKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := k.DeleteValue(WCMValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		k.Close()
		return err
	}
	info, statErr := k.Stat()
	k.Close()
	if !o.KeyExists && statErr == nil && info.ValueCount == 0 && info.SubKeyCount == 0 {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, WCMKey); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Apply lets several connections stay up. The first time it records in home
// what was there before. Needs administrator rights.
func Apply(home string) (changed bool, err error) {
	rec, err := LoadChanges(home)
	if err != nil {
		return false, err
	}
	cur, err := ReadMinimize()
	if err != nil {
		return false, err
	}
	if cur.ValueExists && cur.Value == AllowSimultaneous {
		return false, nil
	}
	if rec.WCMMinimizeConnections == nil {
		rec.WCMMinimizeConnections = &Record{Original: cur, SavedAt: time.Now()}
		if err := rec.Save(home); err != nil {
			return false, fmt.Errorf("could not record the original value, so nothing was changed: %w", err)
		}
	}
	if err := SetMinimize(AllowSimultaneous); err != nil {
		return false, err
	}
	after, err := ReadMinimize()
	if err == nil && (!after.ValueExists || after.Value != AllowSimultaneous) {
		err = fmt.Errorf("the Windows policy is still %s", after.Describe())
	}
	return true, err
}

// Undo puts back what the record in home holds and removes the record. done
// is false if there was nothing recorded. Needs administrator rights.
func Undo(home string) (now MinimizeState, done bool, err error) {
	rec, err := LoadChanges(home)
	if err != nil {
		return now, false, err
	}
	r := rec.WCMMinimizeConnections
	if r == nil {
		return now, false, nil
	}
	if err := RestoreMinimize(r.Original); err != nil {
		return now, false, err
	}
	if now, err = ReadMinimize(); err != nil {
		return now, false, err
	}
	if now.ValueExists != r.Original.ValueExists || (now.ValueExists && now.Value != r.Original.Value) {
		return now, false, fmt.Errorf("after undoing it the Windows policy is %s, expected %s", now.Describe(), r.Original.Describe())
	}
	rec.WCMMinimizeConnections = nil
	return now, true, rec.Save(home)
}
