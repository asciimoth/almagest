package vless

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/gofrs/uuid/v5"
)

func accountKey(id uuid.UUID, routeMode bool) uuid.UUID {
	if routeMode {
		id[6], id[7] = 0, 0
	}
	return id
}

func parseRouteValues(text string) ([]uint16, error) {
	var routes []uint16
	for _, value := range nodekit.SplitListText(text) {
		route, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return nil, errors.New("enter VLESS route values from 0 to 65535")
		}
		routes = append(routes, uint16(route))
	}
	slices.Sort(routes)
	return slices.Compact(routes), nil
}

func formatRouteValues(routes []uint16) string {
	var text []string
	for _, route := range routes {
		text = append(text, strconv.FormatUint(uint64(route), 10))
	}
	return strings.Join(text, "\n")
}

func (c config) hasRoute(route uint16) bool {
	_, found := slices.BinarySearch(c.routes, route)
	return c.vlessRoute && found
}

const routePortPrefix = "route "

type routePort struct {
	value uint16
	input networkInput
}

func (n *serverNode) restoreRoutePorts(ports []uint64) {
	n.routePorts = make(map[uint64]*routePort)
	for _, port := range ports {
		snapshot, ok := n.W.PortSnapshotLocked(port)
		if !ok {
			continue
		}
		suffix, ok := strings.CutPrefix(snapshot.Name, routePortPrefix)
		if !ok {
			continue
		}
		value, err := strconv.ParseUint(suffix, 10, 16)
		if err == nil && suffix == strconv.FormatUint(value, 10) {
			n.routePorts[port] = &routePort{value: uint16(value)}
		}
	}
}

func (n *serverNode) reviewRoutePorts(restoring bool) error {
	existing := make(map[uint16]bool, len(n.routePorts))
	for port, route := range n.routePorts {
		// During restore, links can arrive after the port.
		if !restoring && !n.config.hasRoute(route.value) && !n.PortHasLinks(port) {
			n.W.RemovePortLocked(port)
			continue
		}
		existing[route.value] = true
	}
	if n.config.vlessRoute {
		for _, value := range n.config.routes {
			if existing[value] {
				continue
			}
			port := links.NetworkPort("right", routePortPrefix+strconv.FormatUint(uint64(value), 10))
			port.Node = n.ID
			id, err := n.W.AddPortLocked(port)
			if err != nil {
				return err
			}
			n.routePorts[id] = &routePort{value: value}
		}
	}
	return nil
}

func (n *serverNode) routeNetworks() map[uint16]links.NetworkCloser {
	if !n.config.vlessRoute {
		return nil
	}
	networks := make(map[uint16]links.NetworkCloser, len(n.config.routes))
	for _, value := range n.config.routes {
		networks[value] = nil
	}
	for _, route := range n.routePorts {
		if _, ok := networks[route.value]; ok {
			networks[route.value] = route.input.network()
		}
	}
	return networks
}

func (n *serverNode) routeInputsReady() bool {
	for _, route := range n.routePorts {
		if n.config.hasRoute(route.value) && route.input.link != 0 && !route.input.ready() {
			return false
		}
	}
	return true
}
