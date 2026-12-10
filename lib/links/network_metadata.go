package links

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
)

// NetworkMetadata describes where consumers can listen on the current Network.
// AddrHints holds bare IP addresses and hostnames, highest priority first.
// A NetworkMetadata event replaces the complete snapshot on a live link.
type NetworkMetadata struct {
	AddrHints []string
}

// Clone copies the snapshot and its address list.
func (m NetworkMetadata) Clone() NetworkMetadata {
	m.AddrHints = slices.Clone(m.AddrHints)
	return m
}

// MergeNetworkMetadata preserves upstream priority, then each upstream's
// address order. Callers supply upstreams in stable port or link order.
func MergeNetworkMetadata(inputs ...NetworkMetadata) NetworkMetadata {
	var result NetworkMetadata
	seen := make(map[string]bool)
	for _, input := range inputs {
		for _, host := range input.AddrHints {
			if host != "" && !seen[host] {
				result.AddrHints = append(result.AddrHints, host)
				seen[host] = true
			}
		}
	}
	return result
}

// ListenHost selects a bind host for an explicit IPv4 or IPv6 wildcard.
// Pass the previous selection while its listener is healthy. Pass an empty
// previous host for a new socket or a new network.
func (m NetworkMetadata) ListenHost(configured, previous string) string {
	wildcard, err := netip.ParseAddr(configured)
	wildcard = wildcard.Unmap()
	if err != nil || !wildcard.IsUnspecified() {
		return configured
	}
	var hostname, firstIP, otherIP string
	var hasSameFamilyWildcard bool
	for _, host := range m.AddrHints {
		addr, err := netip.ParseAddr(host)
		addr = addr.Unmap()
		switch {
		case err != nil:
			hostname = cmp.Or(hostname, host)
		case addr.Is4() != wildcard.Is4():
			if !addr.IsUnspecified() && (otherIP == "" || host == previous) {
				otherIP = host
			}
			continue
		case addr.IsUnspecified():
			hasSameFamilyWildcard = true
			continue
		default:
			firstIP = cmp.Or(firstIP, host)
		}
		if host != "" && host == previous {
			return previous
		}
	}
	if hasSameFamilyWildcard {
		otherIP = ""
	}
	return cmp.Or(firstIP, hostname, otherIP, configured)
}

// ListenerAddress reports the bound endpoint when the selected bind host is a wildcard.
func ListenerAddress(requested string, bound net.Addr) string {
	host, _, err := net.SplitHostPort(requested)
	if err == nil && net.ParseIP(host).IsUnspecified() && bound != nil {
		if address := bound.String(); address != "" {
			return address
		}
	}
	return requested
}

// UDPListenHost selects a listen host compatible with the UDP network.
func (m NetworkMetadata) UDPListenHost(network, configured, previous string) string {
	host := m.ListenHost(configured, previous)
	if network == "udp" || host == configured {
		return host
	}
	addr, _ := netip.ParseAddr(host)
	addr = addr.Unmap()
	if (network == "udp4" && addr.Is6()) || (network == "udp6" && addr.Is4()) {
		return configured
	}
	return host
}
