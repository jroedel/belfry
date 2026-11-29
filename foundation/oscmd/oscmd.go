// Package oscmd runs the operating system's own commands (systemctl,
// useradd) through an interface, so code that installs a service can be
// tested without changing the machine the tests run on.
//
// This is a foundation leaf: it knows commands, not sentinels.
package oscmd

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

// Runner runs one command and reports whether it succeeded.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) error
}

// Exec runs commands for real. A failure carries the command line and what
// the command printed, since that is what says why.
type Exec struct{}

func (Exec) Run(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", line(name, args), err, bytes.TrimSpace(out))
	}
	return nil
}

// Recorder records the commands it is given instead of running them, for
// tests. Fail makes a command line fail with the given error.
type Recorder struct {
	Fail map[string]error

	mu    sync.Mutex
	calls []string
}

func (r *Recorder) Run(_ context.Context, name string, args ...string) error {
	l := line(name, args)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, l)
	return r.Fail[l]
}

// Calls is every command line run so far, in order.
func (r *Recorder) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func line(name string, args []string) string {
	return strings.Join(append([]string{name}, args...), " ")
}
