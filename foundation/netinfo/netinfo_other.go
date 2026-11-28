//go:build !linux

package netinfo

import "errors"

// DefaultRoute is not implemented on this system yet.
func DefaultRoute() (Route, error) { return Route{}, errors.ErrUnsupported }

// Resolvers is not implemented on this system yet.
func Resolvers() ([]string, error) { return nil, errors.ErrUnsupported }
