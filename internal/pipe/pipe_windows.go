//go:build windows

// Package pipe connects the SplitLink app and the service over a Windows
// named pipe that only one Windows account can open, and only from this
// PC. There is no network port.
package pipe

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	bufferSize = 64 << 10
	maxClients = 32
	// What a client may do: read, write, wait. Not "create another
	// instance" (0x4, part of GENERIC_WRITE), which would let a program
	// pretend to be the service.
	clientAccess = windows.FILE_GENERIC_READ | windows.FILE_WRITE_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA
)

var (
	// ErrNotRunning means nobody listens on the pipe.
	ErrNotRunning = errors.New("the SplitLink service is not running")
	// ErrImpostor means that another program listens on the pipe.
	ErrImpostor = errors.New("another program pretends to be the SplitLink service; nothing was sent to it")
	// ErrDenied means the pipe belongs to another Windows account.
	ErrDenied = errors.New("the SplitLink service was installed for another Windows account")
)

// Path is the full name of a pipe.
func Path(name string) string { return `\\.\pipe\` + name }

// Listener is the service's end.
type Listener struct {
	path  *uint16
	sa    *windows.SecurityAttributes
	max   int
	first windows.Handle // made by Listen, used by the first Serve round
}

// Listen creates the pipe. Besides user (a SID), only Windows itself may
// use it. It fails if the pipe exists already, whoever made it.
func Listen(name, user string) (*Listener, error) { return listen(name, user, "SY") }

// ListenAsUser is Listen for tests, which run as an ordinary account:
// every program of this account could listen too.
func ListenAsUser(name string) (*Listener, error) {
	user, err := CurrentUser()
	if err != nil {
		return nil, err
	}
	return listen(name, user, user)
}

func listen(name, user, server string) (*Listener, error) {
	if _, err := windows.StringToSid(user); err != nil {
		return nil, fmt.Errorf("%q is not a Windows account's SID: %w", user, err)
	}
	// The account sees the pipe with the rights above; anyone who comes
	// over the network (NU) is refused whoever they are.
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(D;;GA;;;NU)(A;;GA;;;%s)(A;;0x%x;;;%s)", server, clientAccess, user))
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(Path(name))
	if err != nil {
		return nil, err
	}
	l := &Listener{path: p, sa: &windows.SecurityAttributes{SecurityDescriptor: sd}, max: maxClients}
	l.sa.Length = uint32(unsafe.Sizeof(*l.sa))
	l.first, err = l.instance(true)
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", Path(name), err)
	}
	return l, nil
}

func (l *Listener) instance(first bool) (windows.Handle, error) {
	mode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		mode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(l.path, mode,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		uint32(l.max)+1, bufferSize, bufferSize, 0, l.sa)
}

// Serve answers one line per connection with handle until ctx ends, and
// returns when every answer has been given or cut off. ctx is passed on.
func (l *Listener) Serve(ctx context.Context, maxLine int, handle func(ctx context.Context, line []byte) []byte) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, l.max)
	next := l.first
	l.first = 0
	for {
		if next == 0 {
			h, err := l.instance(false)
			if err != nil {
				return err
			}
			next = h
		}
		if err := connect(ctx, next); err != nil {
			windows.CloseHandle(next)
			if ctx.Err() != nil {
				return nil
			}
			next = 0 // that client was gone again at once
			continue
		}
		h := next
		next = 0
		slots <- struct{}{} // a full house: clients wait for a free instance
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			f := os.NewFile(uintptr(h), "pipe")
			defer f.Close()
			stop := context.AfterFunc(ctx, func() { f.SetDeadline(time.Now().Add(time.Second)) })
			defer stop()
			f.SetReadDeadline(time.Now().Add(5 * time.Second))
			line, err := readLine(f, maxLine)
			if err != nil {
				return
			}
			answer := handle(ctx, line)
			f.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := f.Write(append(answer, '\n')); err != nil {
				return
			}
			// The client closes first; closing now could throw away what it
			// has not read yet.
			f.SetReadDeadline(time.Now().Add(5 * time.Second))
			io.Copy(io.Discard, io.LimitReader(f, 1024))
		}()
	}
}

// connect waits for a client.
func connect(ctx context.Context, h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	switch err := windows.ConnectNamedPipe(h, ov); {
	case errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case err != nil && !errors.Is(err, windows.ERROR_IO_PENDING):
		return err
	}
	stop := context.AfterFunc(ctx, func() { windows.CancelIoEx(h, ov) })
	defer stop()
	var n uint32
	return windows.GetOverlappedResult(h, ov, &n, true)
}

func readLine(r io.Reader, limit int) ([]byte, error) {
	b, err := bufio.NewReader(io.LimitReader(r, int64(limit)+1)).ReadBytes('\n')
	if err != nil {
		if len(b) > limit {
			err = errors.New("the line is too long")
		}
		return nil, err
	}
	return bytes.TrimRight(b, "\r\n"), nil
}

// Call sends one line and returns the answer. server is the process that
// must own the pipe, so that nothing is said to a program that took the
// pipe's name while the service was not running; 0 accepts any.
func Call(ctx context.Context, name string, server uint32, line []byte, maxLine int) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(Path(name))
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	for end := time.Now().Add(5 * time.Second); ; {
		// The service may learn who calls, but not act as that user.
		h, err = windows.CreateFile(p, clientAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		// Between two clients there may be no free instance for a moment,
		// and that moment is long on a busy PC.
		busy := errors.Is(err, windows.ERROR_PIPE_BUSY)
		switch {
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return nil, ErrDenied
		case !busy && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			return nil, err
		case ctx.Err() != nil || time.Now().After(end) || !busy && time.Until(end) < 3*time.Second:
			return nil, ErrNotRunning
		}
		time.Sleep(20 * time.Millisecond)
	}
	f := os.NewFile(uintptr(h), "pipe")
	defer f.Close()
	if server != 0 {
		var pid uint32
		if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil || pid != server {
			return nil, ErrImpostor
		}
	}
	if d, ok := ctx.Deadline(); ok {
		f.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { f.SetDeadline(time.Now()) })
	defer stop()
	if _, err := f.Write(append(bytes.Clone(line), '\n')); err != nil {
		return nil, fmt.Errorf("asking the service: %w", err)
	}
	b, err := readLine(f, maxLine)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) { // a moment before ctx notices
			return nil, context.DeadlineExceeded
		}
		return nil, fmt.Errorf("the service did not answer: %w", err)
	}
	return b, nil
}

// CurrentUser is the SID of the account this program runs as.
func CurrentUser() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
