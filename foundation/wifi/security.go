package wifi

import "time"

// AP is one access point a scan heard.
type AP struct {
	// SSID is the network's name as SSID cleans it: "" for a hidden
	// network, and always valid UTF-8 with no NUL in it.
	SSID      string
	BSSID     string
	FreqMHz   int
	SignalDBm int
	Security

	// Age is how long ago the radio last heard it.
	Age time.Duration
}

// Security is what an access point's RSN element says about how it is
// joined.
type Security struct {
	// Kind: open (no RSN element; WEP and WPA1-only networks look the same,
	// and are rare enough not to be told apart here), owe, wpa2-psk,
	// wpa3-sae, wpa3-transition (both), wpa2-enterprise,
	// wpa3-enterprise-192, or other.
	Kind string
	// FT is fast roaming (802.11r) offered.
	FT bool
	// PMF is protected management frames: required, capable or off.
	PMF string
}

// The AKM suite selectors that matter here (IEEE 802.11, table 9-151), in
// the Wi-Fi Alliance's OUI 00-0F-AC.
const (
	akm8021X        = 0x000FAC01
	akmPSK          = 0x000FAC02
	akmFT8021X      = 0x000FAC03
	akmFTPSK        = 0x000FAC04
	akm8021XSHA256  = 0x000FAC05
	akmPSKSHA256    = 0x000FAC06
	akmSAE          = 0x000FAC08
	akmFTSAE        = 0x000FAC09
	akmSuiteB       = 0x000FAC0B
	akmSuiteB192    = 0x000FAC0C
	akmFT8021XSHA38 = 0x000FAC0D
	akmOWE          = 0x000FAC12
	akmFTPSKSHA384  = 0x000FAC13
	akmPSKSHA384    = 0x000FAC14
	akmSAEExt       = 0x000FAC18
	akmFTSAEExt     = 0x000FAC19

	capMFPR = 0x0040 // management frame protection required
	capMFPC = 0x0080 // management frame protection capable
)

// Classify names the security an access point offers from its RSN
// element: whether it has one, its AKM suites and its capabilities.
func Classify(hasRSN bool, akms []uint32, caps uint16) Security {
	if !hasRSN {
		return Security{Kind: "open", PMF: "off"}
	}

	var s Security
	has := map[string]bool{}
	for _, a := range akms {
		switch a {
		case akmPSK, akmPSKSHA256, akmPSKSHA384:
			has["psk"] = true
		case akmFTPSK, akmFTPSKSHA384:
			has["psk"], s.FT = true, true
		case akmSAE, akmSAEExt:
			has["sae"] = true
		case akmFTSAE, akmFTSAEExt:
			has["sae"], s.FT = true, true
		case akm8021X, akm8021XSHA256:
			has["eap"] = true
		case akmFT8021X, akmFT8021XSHA38:
			has["eap"], s.FT = true, true
		case akmSuiteB, akmSuiteB192:
			has["eap192"] = true
		case akmOWE:
			has["owe"] = true
		}
	}

	switch {
	case has["sae"] && has["psk"]:
		s.Kind = "wpa3-transition"
	case has["sae"]:
		s.Kind = "wpa3-sae"
	case has["psk"]:
		s.Kind = "wpa2-psk"
	case has["eap192"]:
		s.Kind = "wpa3-enterprise-192"
	case has["eap"]:
		s.Kind = "wpa2-enterprise"
	case has["owe"]:
		s.Kind = "owe"
	default:
		s.Kind = "other"
	}

	switch {
	case caps&capMFPR != 0:
		s.PMF = "required"
	case caps&capMFPC != 0:
		s.PMF = "capable"
	default:
		s.PMF = "off"
	}
	return s
}
