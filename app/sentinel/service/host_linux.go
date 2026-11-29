package service

import (
	"errors"
	"os"
	"os/user"
	"strconv"

	"github.com/jroedel/belfry/foundation/oscmd"
)

// Default is this machine.
func Default() (Host, error) {
	return Host{Run: oscmd.Exec{}, LookupUser: lookupUser, Chown: os.Lchown}, nil
}

func lookupUser(name string) (uid, gid int, found bool, err error) {
	u, err := user.Lookup(name)
	if _, ok := errors.AsType[user.UnknownUserError](err); ok {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if uid, err = strconv.Atoi(u.Uid); err != nil {
		return 0, 0, false, err
	}
	if gid, err = strconv.Atoi(u.Gid); err != nil {
		return 0, 0, false, err
	}
	return uid, gid, true, nil
}
