//go:build !windows

package netinfo

func npcap() NpcapStatus { return NpcapStatus{} }
