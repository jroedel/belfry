package netconf

import (
	"errors"
	"fmt"
	"net"

	"github.com/jsimonetti/rtnetlink/v2"
	"github.com/jsimonetti/rtnetlink/v2/driver"
	"golang.org/x/sys/unix"
)

// AddVLAN makes a VLAN subinterface of parent for VLAN id, tagged 802.1Q,
// and brings it up. undo deletes it; call it once, whatever happens.
func AddVLAN(parent string, id int) (name string, undo func() error, err error) {
	if id < 1 || id > 4094 {
		return "", nil, fmt.Errorf("a VLAN id is from 1 to 4094, not %d", id)
	}
	p, err := net.InterfaceByName(parent)
	if err != nil {
		return "", nil, err
	}
	name = VLANName(parent, id)
	if _, err := net.InterfaceByName(name); err == nil {
		return "", nil, fmt.Errorf("%s exists already; something else made it, so it is left alone", name)
	}

	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		return "", nil, fmt.Errorf("opening rtnetlink: %w", err)
	}
	vid := uint16(id)
	err = conn.Link.New(&rtnetlink.LinkMessage{
		Family: unix.AF_UNSPEC,
		Attributes: &rtnetlink.LinkAttributes{
			Name: name, Type: uint32(p.Index),
			Info: &rtnetlink.LinkInfo{Kind: "vlan", Data: &driver.Vlan{ID: &vid}},
		},
	})
	if err != nil {
		conn.Close()
		return "", nil, fmt.Errorf("making %s: %w", name, err)
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		conn.Close()
		return "", nil, fmt.Errorf("finding %s after making it: %w", name, err)
	}
	del := func() error {
		defer conn.Close()
		if err := conn.Link.Delete(uint32(ifi.Index)); err != nil && !errors.Is(err, unix.ENODEV) {
			return fmt.Errorf("deleting %s: %w", name, err)
		}
		return nil
	}
	if err := conn.Link.Set(&rtnetlink.LinkMessage{
		Family: unix.AF_UNSPEC, Index: uint32(ifi.Index), Flags: unix.IFF_UP, Change: unix.IFF_UP,
	}); err != nil {
		return "", nil, errors.Join(fmt.Errorf("bringing %s up: %w", name, err), del())
	}
	return name, del, nil
}
