//go:build !linux

package netprobe

import "errors"

func bindToDevice(fd uintptr, iface string) error {
	return errors.New("binding a probe to an interface is built for Linux only so far")
}
