package service

import "fmt"

// Request is what the service asks of its root helper. It is named by a
// file's name in the requests folder and by nothing else: the helper reads
// no file's contents, so nothing the service (or belfry, through it) says
// ever becomes an argument or a path for a command run as root.
type Request struct{ value string }

var requests = make(map[string]Request)

var (
	// RequestUninstall removes the sentinel from the machine.
	RequestUninstall = newRequest("uninstall")
	// RequestDisable stops the service and keeps it from starting at boot,
	// leaving its files; what a retired sentinel asks for.
	RequestDisable = newRequest("disable")
	// RequestUpdate installs the release the service has staged in
	// UpdateDir, after checking it again (update.go).
	RequestUpdate = newRequest("update")
	// RequestRefresh rewrites the units as the installed binary would
	// write them, outside a probation (RefreshUnits).
	RequestRefresh = newRequest("refresh")
)

func newRequest(value string) Request {
	r := Request{value: value}
	requests[value] = r
	return r
}

func (r Request) String() string               { return r.value }
func (r Request) Equal(other Request) bool     { return r == other }
func (r Request) IsZero() bool                 { return r.value == "" }
func (r Request) MarshalText() ([]byte, error) { return []byte(r.value), nil }
func (r *Request) UnmarshalText(data []byte) error {
	parsed, err := ParseRequest(string(data))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// ParseRequest reads a request from its name.
func ParseRequest(value string) (Request, error) {
	r, ok := requests[value]
	if !ok {
		return Request{}, fmt.Errorf("%q is not a request the helper takes", value)
	}
	return r, nil
}

// MustParseRequest is ParseRequest for names known to be good.
func MustParseRequest(value string) Request {
	r, err := ParseRequest(value)
	if err != nil {
		panic(err)
	}
	return r
}
