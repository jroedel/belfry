package service

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/oscmd"
)

// Default is this machine.
func Default() (Host, error) {
	return Host{Run: oscmd.Exec{}, LookupUser: lookupUser, Chown: os.Lchown, StanceRadios: stanceRadios, CtrlGroup: ctrlGroup}, nil
}

// ctrlGroup is the group of the first of OSCtrlDirs there is, when it isn't
// root's.
func ctrlGroup() (string, bool) {
	for _, dir := range OSCtrlDirs {
		fi, err := os.Stat(dir)
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Gid == 0 {
			return "", false
		}
		g, err := user.LookupGroupId(strconv.Itoa(int(st.Gid)))
		if err != nil {
			return "", false
		}
		return g.Name, true
	}
	return "", false
}

// stanceRadios are this machine's Wi-Fi interfaces but the one its default
// route goes over, which a stance must never take.
func stanceRadios() ([]string, error) {
	list, err := ifaces.System().List()
	if err != nil {
		return nil, err
	}
	route, _ := netinfo.DefaultRoute()
	var out []string
	for _, i := range list {
		if i.Wireless && i.Name != route.Iface {
			out = append(out, i.Name)
		}
	}
	return out, nil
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
