package v2

import (
	"net/netip"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/types/views"
)

// nodeRoutes is one node's subnet routes and exit-node status.
type nodeRoutes struct {
	subnet []netip.Prefix
	isExit bool
}

// NewNodeRoutes precomputes what a pair scan would otherwise recompute for
// every pair it visits. Callers of [BuildPeerMapPairScan] build it and pass it
// in, so a caller that already has one does not build a second.
func NewNodeRoutes(
	nodes views.Slice[types.NodeView],
) map[types.NodeID]nodeRoutes {
	routeInfo := make(map[types.NodeID]nodeRoutes, nodes.Len())
	for _, n := range nodes.All() {
		routeInfo[n.ID()] = nodeRoutes{subnet: n.SubnetRoutes(), isExit: n.IsExitNode()}
	}

	return routeInfo
}

// BuildPeerMapPairScan is the all-pairs scan that [BuildPeerMapIndexed]
// replaced, copied from
// juanfont/headscale@565fd254d06c4c7f9a8cad1714a43445c79ba420
// (hscontrol/policy/v2/policy.go:630-648; the precompute at 616-624 became
// [NewNodeRoutes]). Only pm.matchers and the route data became parameters.
//
// Keep it behaving like 565fd254. It is the fallback BuildPeerMap runs when
// useIndexedPeerMap is false, and the reference the differential tests compare
// against — comparing against BuildPeerMap instead would compare the new code
// with itself.
func BuildPeerMapPairScan(
	nodes views.Slice[types.NodeView],
	matchers []matcher.Match,
	routeInfo map[types.NodeID]nodeRoutes,
) map[types.NodeID][]types.NodeView {
	ret := make(map[types.NodeID][]types.NodeView, nodes.Len())

	// Build the map of all peers according to the matchers.
	for i := range nodes.Len() {
		for j := i + 1; j < nodes.Len(); j++ {
			if nodes.At(i).ID() == nodes.At(j).ID() {
				continue
			}

			ri, rj := routeInfo[nodes.At(i).ID()], routeInfo[nodes.At(j).ID()]
			if nodes.At(i).CanAccessWithRoutes(matchers, nodes.At(j), ri.subnet, rj.subnet, rj.isExit) ||
				nodes.At(j).CanAccessWithRoutes(matchers, nodes.At(i), rj.subnet, ri.subnet, ri.isExit) {
				ret[nodes.At(i).ID()] = append(ret[nodes.At(i).ID()], nodes.At(j))
				ret[nodes.At(j).ID()] = append(ret[nodes.At(j).ID()], nodes.At(i))
			}
		}
	}

	return ret
}
