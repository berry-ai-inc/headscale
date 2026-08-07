package v2

import (
	"fmt"
	"net/netip"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Node and policy fixtures for the peer-map tests; no tests of its own.

// hubSpokePolicy is a bastion-tier tailnet: a few hubs (tag:hub), many spokes
// (tag:spoke), engineers reach hubs, hubs reach spokes, no spoke-to-spoke. It
// bounds each spoke's netmap at the hub count however many spokes there are, at
// the cost of engineers not reaching spokes directly at all.
//
// Note that against a fleet from [buildFleet] the second grant is inert and
// this policy compiles to ONE matcher, not two: buildFleet creates only tagged
// nodes, so boen@ owns nothing, the source set resolves empty and the rule
// compiles away. Anything quoting a matcher count for this policy has to read
// it from len(pm.matchers) rather than count the grants.
const hubSpokePolicy = `{
  "tagOwners": {
    "tag:hub":   ["boen@"],
    "tag:spoke": ["boen@"]
  },
  "grants": [
    { "src": ["tag:hub"],   "dst": ["tag:spoke"], "ip": ["*"] },
    { "src": ["boen@"],     "dst": ["tag:hub"],   "ip": ["*"] }
  ]
}`

func mkNode(id uint64, tag string) types.Node {
	v4 := netip.AddrFrom4([4]byte{
		100, 64, byte(id >> 8 & 0xff), byte(id & 0xff),
	})

	return types.Node{
		ID:             types.NodeID(id),
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		IPv4:           &v4,
		Hostname:       fmt.Sprintf("n%d", id),
		GivenName:      fmt.Sprintf("n%d", id),
		Tags:           types.Strings{tag},
		RegisterMethod: "authkey",
		Hostinfo:       &tailcfg.Hostinfo{},
	}
}

// buildFleet returns the hubs as IDs 1..hubs followed by the spokes, so a test
// can tell the tiers apart by ID alone. Every node is tagged, none is
// user-owned — which is why hubSpokePolicy's second grant compiles away.
func buildFleet(spokes, hubs int) []types.NodeView {
	out := make([]types.NodeView, 0, spokes+hubs)

	var id uint64 = 1
	for range hubs {
		n := mkNode(id, "tag:hub")
		out = append(out, n.View())
		id++
	}

	for range spokes {
		n := mkNode(id, "tag:spoke")
		out = append(out, n.View())
		id++
	}

	return out
}
