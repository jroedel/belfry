//go:build !linux

package service

// Default is this machine, which has no service to install yet.
func Default() (Host, error) { return Host{}, ErrUnsupported }
