//go:build !linux

package wifi

// Open reports that this system has no Wi-Fi reader yet.
func Open() (Reader, error) { return nil, ErrUnsupported }
