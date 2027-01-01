//go:build windows

package l2

// Open returns a raw-frame handle on an Npcap device such as
// \Device\NPF_{InterfaceGuid}. Opening needs Administrator rights unless Npcap
// was installed with non-admin access enabled.
func Open(dev string) (Backend, error) {
	return openNpcap(dev)
}
