package wifi

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// errScanAborted is the kernel's NL80211_CMD_SCAN_ABORTED: the scan was
// cut short (by a connect, or the interface going down).
var errScanAborted = errors.New("the kernel aborted the scan")

// aLongTimeAgo is a deadline already past, which ends a wait at once.
var aLongTimeAgo = time.Unix(1, 0)

// triggerScan asks the radio at ifindex for a scan of every network, and
// waits until the kernel says its results are in, or ctx ends.
//
// It is written here rather than taken from github.com/mdlayher/wifi,
// whose Scan (v0.10.0) puts the wildcard SSID in the request as one NUL
// byte: a scan for the network named "\x00", not for every network.
// mac80211 drivers report every beacon they hear during the scan anyway,
// so it went unnoticed; brcmfmac, the Raspberry Pi's own radio, scans in
// its firmware and keeps only the networks asked for, so its scans came
// back empty and the kernel's cache held only the associated network,
// ageing (belfry #75). The wildcard is a zero-length SSID, as iw sends it.
func triggerScan(ctx context.Context, ifindex int) error {
	conn, err := genetlink.Dial(&netlink.Config{Strict: true})
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	// A cancelled ctx without a deadline ends the wait too.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(aLongTimeAgo) })
	defer stop()

	family, err := conn.GetFamily(unix.NL80211_GENL_NAME)
	if err != nil {
		return err
	}
	group := uint32(0)
	for _, g := range family.Groups {
		if g.Name == unix.NL80211_MULTICAST_GROUP_SCAN {
			group = g.ID
		}
	}
	if group == 0 {
		return fmt.Errorf("the kernel's nl80211 has no %q group", unix.NL80211_MULTICAST_GROUP_SCAN)
	}
	// Joined before the scan is asked for, so its end can't be missed.
	if err := conn.JoinGroup(group); err != nil {
		return err
	}
	defer conn.LeaveGroup(group)

	data, err := scanRequest(ifindex)
	if err != nil {
		return err
	}
	req := genetlink.Message{
		Header: genetlink.Header{Command: unix.NL80211_CMD_TRIGGER_SCAN, Version: family.Version},
		Data:   data,
	}
	// The acknowledgement comes back on this connection among the group's
	// messages; a refusal (EBUSY while another scan runs) is its error.
	if _, err := conn.Send(req, family.ID, netlink.Request|netlink.Acknowledge); err != nil {
		return err
	}

	for {
		msgs, _, err := conn.Receive()
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return err
		}
		for _, m := range msgs {
			switch m.Header.Command {
			case unix.NL80211_CMD_NEW_SCAN_RESULTS, unix.NL80211_CMD_SCAN_ABORTED:
			default:
				continue
			}
			if index, ok := ifindexOf(m.Data); !ok || index != ifindex {
				continue
			}
			if m.Header.Command == unix.NL80211_CMD_SCAN_ABORTED {
				return errScanAborted
			}
			return nil
		}
	}
}

// scanRequest is NL80211_CMD_TRIGGER_SCAN's attributes: the interface, and
// one SSID to scan for, the zero-length wildcard.
func scanRequest(ifindex int) ([]byte, error) {
	enc := netlink.NewAttributeEncoder()
	enc.Uint32(unix.NL80211_ATTR_IFINDEX, uint32(ifindex))
	enc.Nested(unix.NL80211_ATTR_SCAN_SSIDS, func(ae *netlink.AttributeEncoder) error {
		ae.Bytes(1, []byte{})
		return nil
	})
	return enc.Encode()
}

// ifindexOf is the interface a scan message is about.
func ifindexOf(data []byte) (int, bool) {
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return 0, false
	}
	for ad.Next() {
		if ad.Type() == unix.NL80211_ATTR_IFINDEX {
			return int(ad.Uint32()), true
		}
	}
	return 0, false
}
