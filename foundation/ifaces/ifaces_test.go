package ifaces_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jroedel/belfry/foundation/ifaces"
)

// sysfs writes an invented /sys/class/net and /proc under a folder.
func sysfs(t *testing.T) ifaces.Reader {
	t.Helper()
	root := t.TempDir()
	write := func(p, body string) {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sys/eth0/address", "00:00:5e:00:53:01")
	write("sys/eth0/operstate", "up")
	write("sys/eth0/carrier", "1")
	write("sys/eth0/speed", "1000")
	write("sys/eth0/duplex", "full")
	write("sys/wlan0/address", "00:00:5e:00:53:02")
	write("sys/wlan0/operstate", "dormant")
	write("sys/wlan0/flags", "0x1003")
	write("sys/wlan0/carrier", "0")
	write("sys/wlan0/speed", "-1")
	write("sys/wlan0/duplex", "unknown")
	os.MkdirAll(filepath.Join(root, "sys/wlan0/wireless"), 0o755)
	write("sys/eth0.10/operstate", "up")
	write("sys/eth0.10/carrier", "1")
	write("proc/net/vlan/config", "VLAN Dev name | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\neth0.10        | 10  | eth0")

	return ifaces.Reader{
		Sys: filepath.Join(root, "sys"), Proc: filepath.Join(root, "proc"),
		Addrs: func(name string) ([]string, error) {
			if name == "eth0" {
				return []string{"192.0.2.41/24", "2001:db8::41/64"}, nil
			}
			return nil, nil
		},
	}
}

func TestList(t *testing.T) {
	list, err := sysfs(t).List()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]ifaces.Info{}
	for _, i := range list {
		by[i.Name] = i
	}

	eth := by["eth0"]
	if !eth.Up || !eth.Carrier || eth.SpeedMbps != 1000 || eth.Duplex != "full" || eth.Wireless || eth.MAC != "00:00:5e:00:53:01" || len(eth.Addrs) != 2 {
		t.Errorf("eth0 = %+v", eth)
	}
	wlan := by["wlan0"]
	if !wlan.Up || wlan.Carrier || wlan.SpeedMbps != 0 || wlan.Duplex != "" || !wlan.Wireless {
		t.Errorf("wlan0 = %+v", wlan)
	}
	if by["eth0.10"].VLAN != 10 {
		t.Errorf("eth0.10 = %+v; want VLAN 10", by["eth0.10"])
	}
}

func TestNoSysfs(t *testing.T) {
	r := ifaces.Reader{Sys: filepath.Join(t.TempDir(), "missing")}
	if _, err := r.List(); !errors.Is(err, ifaces.ErrUnsupported) {
		t.Errorf("no sysfs = %v; want ErrUnsupported", err)
	}
}
