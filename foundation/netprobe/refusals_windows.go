package netprobe

import "syscall"

// refusals are the errors that mean an answer said no. Winsock reports
// them with its own numbers, which syscall's ECONNREFUSED and the rest
// don't match on Windows: WSAECONNREFUSED, WSAEHOSTUNREACH,
// WSAENETUNREACH and WSAEHOSTDOWN.
var refusals = []error{syscall.Errno(10061), syscall.Errno(10065), syscall.Errno(10051), syscall.Errno(10064)}
