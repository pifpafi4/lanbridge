//go:build windows

package netinfo

import "github.com/pifpafi4/lanbridge/internal/l2"

func npcap() NpcapStatus {
	return NpcapStatus{Installed: l2.Installed(), Version: l2.Version()}
}
