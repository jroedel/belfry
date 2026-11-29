//go:build !windows

package netprobe

import "syscall"

// refusals are the errors that mean an answer said no: a reset, or an
// ICMP error that the kernel turned into an error on the socket.
var refusals = []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN}
