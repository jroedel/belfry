package netinfo

import (
	"os"
)

// DefaultRoute is the IPv4 default route.
func DefaultRoute() (Route, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return Route{}, err
	}
	defer f.Close()
	return parseRoutes(f)
}

// Resolvers is the DNS servers this machine was given, each as host:53.
// Behind systemd-resolved, /etc/resolv.conf names only its local stub;
// the servers the network handed out are in resolved's own copy, and
// probing those is the point.
func Resolvers() ([]string, error) {
	servers, err := readResolvConf("/etc/resolv.conf")
	if err != nil || !isStub(servers) {
		return servers, err
	}
	if upstream, err := readResolvConf("/run/systemd/resolve/resolv.conf"); err == nil && len(upstream) > 0 {
		return upstream, nil
	}
	return servers, nil
}

func readResolvConf(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseResolvConf(f)
}
