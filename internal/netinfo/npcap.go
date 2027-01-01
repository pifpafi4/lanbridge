package netinfo

// NpcapStatus describes the Npcap installation that raw frames need on Windows.
type NpcapStatus struct {
	Installed bool
	Version   string
}

// Npcap reports whether Npcap is installed and which version. Elsewhere than
// on Windows raw frames need no extra software, so nothing is installed.
func Npcap() NpcapStatus {
	return npcap()
}
