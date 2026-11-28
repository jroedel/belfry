package sentinelbus

import "fmt"

// Profile is a sentinel's hardware profile (docs/04, "Hardware"), chosen with
// its enrolment code and nowhere else.
type Profile struct{ value string }

var profiles = make(map[string]Profile)

var (
	ProfilePi5              = newProfile("pi5")
	ProfilePi5Portable      = newProfile("pi5-portable")
	ProfileLinux            = newProfile("linux")
	ProfileWindowsDedicated = newProfile("windows-dedicated")
	ProfileWindowsShared    = newProfile("windows-shared")
)

// Profiles lists every profile, in the order the console offers them.
func Profiles() []Profile {
	return []Profile{ProfilePi5, ProfilePi5Portable, ProfileLinux, ProfileWindowsDedicated, ProfileWindowsShared}
}

func newProfile(value string) Profile {
	p := Profile{value: value}
	profiles[value] = p
	return p
}

func (p Profile) String() string               { return p.value }
func (p Profile) Equal(other Profile) bool     { return p == other }
func (p Profile) IsZero() bool                 { return p.value == "" }
func (p Profile) MarshalText() ([]byte, error) { return []byte(p.value), nil }
func (p *Profile) UnmarshalText(data []byte) error {
	parsed, err := ParseProfile(string(data))
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

// ParseProfile reads a profile from its name.
func ParseProfile(value string) (Profile, error) {
	p, ok := profiles[value]
	if !ok {
		return Profile{}, fmt.Errorf("%q is not a hardware profile", value)
	}
	return p, nil
}

// MustParseProfile is ParseProfile for names known to be good.
func MustParseProfile(value string) Profile {
	p, err := ParseProfile(value)
	if err != nil {
		panic(err)
	}
	return p
}
