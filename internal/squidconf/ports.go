package squidconf

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"

	"github.com/fromix-de/patchgate/internal/config"
	"github.com/fromix-de/patchgate/internal/rule"
	"github.com/fromix-de/patchgate/internal/store"
)

// ftpData are the ports of the data connections of passive FTP.
const ftpData = "1024:65535"

// Outgoing returns where Squid needs to connect to for policy: the ports of
// the port table, of single rules and of the parent proxy. With a parent and
// without direct destinations only the parent itself is needed; its address
// is known if it is configured by address.
func Outgoing(policy store.Policy, parent config.ParentProxy) gatectl.Target {
	target := gatectl.Target{Any: true}
	if addr, err := netip.ParseAddr(parent.Address); err == nil && len(parent.Direct) == 0 {
		target = gatectl.Target{Hosts: []string{addr.String()}}
	}
	var ports []int
	ftp := false
	if parent.Enabled() {
		ports = append(ports, parent.Port)
	}
	if !parent.Enabled() || len(parent.Direct) > 0 {
		add := func(port int, protocol string) {
			ports = append(ports, port)
			ftp = ftp || protocol == rule.ProtocolFTP
		}
		for _, port := range policy.Ports {
			add(port.Port, port.Protocol)
		}
		for _, targets := range [][]store.PolicyTarget{policy.Clients, policy.Groups} {
			for _, target := range targets {
				for _, entry := range target.Entries {
					if !entry.Override.IsZero() {
						add(entry.Override.Port, entry.Override.Protocol)
					}
				}
			}
		}
	}
	slices.Sort(ports)
	var items []string
	for _, port := range slices.Compact(ports) {
		items = append(items, strconv.Itoa(port))
	}
	if ftp {
		items = append(items, ftpData)
	}
	target.Ports = strings.Join(items, ", ")
	return target
}
