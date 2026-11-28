package netinfo

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseRoutes(t *testing.T) {
	// 192.0.2.1 is 0102 00C0 in the kernel's little-endian hex. The wired
	// route has the lower metric, so it wins over Wi-Fi's.
	table := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlan0	00000000	016433C6	0003	0	0	600	00000000	0	0	0
eth0	00000000	010200C0	0003	0	0	100	00000000	0	0	0
eth0	000200C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	r, err := parseRoutes(strings.NewReader(table))
	if err != nil || r.Gateway.String() != "192.0.2.1" || r.Iface != "eth0" {
		t.Errorf("parseRoutes = %+v, %v; want 192.0.2.1 on eth0", r, err)
	}

	onlyLocal := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\n" +
		"eth0\t000200C0\t00000000\t0001\t0\t0\t100\n"
	if _, err := parseRoutes(strings.NewReader(onlyLocal)); !errors.Is(err, ErrNoRoute) {
		t.Errorf("a table with no default route = %v, want ErrNoRoute", err)
	}
}

func TestParseResolvConf(t *testing.T) {
	conf := `# from DHCP
search example.org
nameserver 192.0.2.53
nameserver 2001:db8::53
nameserver not-an-address
options edns0
`
	got, err := parseResolvConf(strings.NewReader(conf))
	if want := []string{"192.0.2.53:53", "[2001:db8::53]:53"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("parseResolvConf = %v, %v; want %v", got, err, want)
	}

	if !isStub([]string{"127.0.0.53:53"}) || isStub([]string{"192.0.2.53:53"}) {
		t.Error("isStub got systemd-resolved's stub wrong")
	}
}
