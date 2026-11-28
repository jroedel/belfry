package sitebus

import "fmt"

// Role is what a person may do (docs/03, "Roles"). Its zero value is no role
// at all: a person with it sees nothing.
type Role struct{ value string }

var roles = make(map[string]Role)

var (
	// RoleOwner covers the whole deployment: create and archive sites,
	// give anyone a role anywhere, and everything a site admin can do at
	// every site.
	RoleOwner = newRole("owner")
	// RoleAdmin covers one site: everything there, including inviting
	// people.
	RoleAdmin = newRole("admin")
	// RoleViewer covers one site: read everything there, and nothing else.
	RoleViewer = newRole("viewer")
)

func newRole(value string) Role {
	r := Role{value: value}
	roles[value] = r
	return r
}

func (r Role) String() string               { return r.value }
func (r Role) Equal(other Role) bool        { return r == other }
func (r Role) IsZero() bool                 { return r.value == "" }
func (r Role) MarshalText() ([]byte, error) { return []byte(r.value), nil }
func (r *Role) UnmarshalText(data []byte) error {
	parsed, err := ParseRole(string(data))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// ParseRole reads a role from its name.
func ParseRole(value string) (Role, error) {
	r, ok := roles[value]
	if !ok {
		return Role{}, fmt.Errorf("%q is not a role", value)
	}
	return r, nil
}

// MustParseRole is ParseRole for names known to be good.
func MustParseRole(value string) Role {
	r, err := ParseRole(value)
	if err != nil {
		panic(err)
	}
	return r
}

// SiteRole reports whether r is one a person holds at one site (admin or
// viewer), as opposed to owner, which is held everywhere.
func (r Role) SiteRole() bool { return r == RoleAdmin || r == RoleViewer }
