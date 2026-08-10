package v2

import (
	"net/netip"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/types/views"
)

// useIndexedPeerMap picks the global-filter implementation:
// [BuildPeerMapIndexed] when true, [BuildPeerMapPairScan] when false.
// Production goes through [PolicyManager.BuildPeerMap], which takes the lock
// and picks. [BuildPeerMapPairScan] and [NewNodeRoutes] are exported so
// cmd/peermapbench can time the old side against
// [PolicyManager.BuildPeerMap]; this one is exported to match.
//
// Shipping it false fails [TestIndexedPeerMapIsSelected], which asserts this
// constant, and [TestPeerMapDuplicateNodeIDMatchesOldScan], which sees the
// behaviour change.
const useIndexedPeerMap = true

// BuildPeerMapIndexed replaces [BuildPeerMapPairScan] on the global-filter
// path. Same peer map for unique node IDs, without testing pairs that cannot
// possibly match.
//
// Node.canAccess says a source reaches a target when one matcher satisfies
// both of these at once:
//
//	source allowed:  SrcsContainsIPs on the source's IPs, or
//	                 SrcsOverlapsPrefixes on its subnet routes
//
//	target allowed:  DestsContainsIP on the target's IPs, or
//	                 DestsOverlapsPrefixes on its subnet routes, or
//	                 the target is an exit node and DestsIsTheInternet
//
// The first test reads only the source, the second only the target. So one
// walk per matcher can collect both lists at once, after which every source in
// the first reaches every target in the second with nothing left to test. A
// node can be in both lists, or neither.
//
// The peer map does not record which node was the source. Visibility is
// symmetric: if either node may reach the other, both appear in each other's
// netmap, because neither can send a packet without the other's keys and
// endpoints. So the result is one bit per unordered pair, written to both
// nodes. Which of them may open a connection is decided by the packet filter
// ([PolicyManager.FilterForNode]), built separately from the same policy.
//
// Peers come out in Go map order. The old scan listed them in fleet order, but
// the fleet is itself built from a map, so neither order was ever stable; the
// mapper sorts before sending.
//
// The old scan grows with the square of the fleet whatever the policy says.
// This one grows with the peer map: one pass per matcher over the fleet, then
// one visit per allowed pair, per matcher that allows it. So it wins when a
// policy allows far fewer pairs than exist, and by more the larger the fleet.
//
// Two cases go the other way. The first is a policy that allows everything,
// which is what a missing policy compiles to, and one with neither an acls nor
// a grants section: every node lands in both lists, nothing is ruled out, and
// the temporary peer sets use memory the old scan never allocates. The second
// is overlapping matchers, such as the same access granted once per protocol.
// This walks all of them, where the old scan stopped at the first one that
// allowed the pair.
//
// Every matcher must have non-nil address sets, which is true of everything
// [matcher.MatchesFromFilterRules] builds. The old scan tested a matcher's
// destinations only once its sources had matched, so a nil dests set could go
// unnoticed; this one calls DestsIsTheInternet on every matcher.
//
// cmd/peermapbench measures both.
func BuildPeerMapIndexed(
	nodes views.Slice[types.NodeView],
	matchers []matcher.Match,
) map[types.NodeID][]types.NodeView {
	n := nodes.Len()

	// nodeSnapshot is the per-node data the matcher tests read. Function-local,
	// and unrelated to state.Snapshot, the fleet-wide NodeStore one.
	type nodeSnapshot struct {
		view   types.NodeView
		id     types.NodeID
		ips    []netip.Addr
		routes []netip.Prefix
		isExit bool
	}

	// Read once, not once per matcher. None of these is a plain field read:
	// SubnetRoutes and IsExitNode both walk the node's announced routes against
	// its approved ones, and IPs builds a fresh slice.
	snapshots := make([]nodeSnapshot, n)

	for i := range n {
		nv := nodes.At(i)
		snapshots[i] = nodeSnapshot{
			view:   nv,
			id:     nv.ID(),
			ips:    nv.IPs(),
			routes: nv.SubnetRoutes(),
			isExit: nv.IsExitNode(),
		}
	}

	// adj lists peers by position in nodes, not by node ID, and stays nil for a
	// node with no peers. By position because two entries sharing an ID would
	// collapse into one, handing the caller a peer with the right ID but
	// another node's hostname and keys.
	adj := make([]map[int]struct{}, n)

	// Reused across matchers. Each pass refills them from the start and nothing
	// reads them afterwards, so two allocations cover every matcher.
	srcIdx := make([]int, 0, n)
	dstIdx := make([]int, 0, n)

	for _, m := range matchers {
		destsInternet := m.DestsIsTheInternet()

		srcIdx, dstIdx = srcIdx[:0], dstIdx[:0]

		for i := range n {
			snapshot := &snapshots[i]

			if m.SrcsContainsIPs(snapshot.ips...) ||
				(len(snapshot.routes) > 0 && m.SrcsOverlapsPrefixes(snapshot.routes...)) {
				srcIdx = append(srcIdx, i)
			}

			if m.DestsContainsIP(snapshot.ips...) ||
				(len(snapshot.routes) > 0 && m.DestsOverlapsPrefixes(snapshot.routes...)) ||
				(snapshot.isExit && destsInternet) {
				dstIdx = append(dstIdx, i)
			}
		}

		for _, source := range srcIdx {
			for _, target := range dstIdx {
				// By ID rather than by position, matching the old scan,
				// which skipped every pair sharing a node ID.
				if snapshots[source].id == snapshots[target].id {
					continue
				}

				if adj[source] == nil {
					adj[source] = make(map[int]struct{})
				}

				if adj[target] == nil {
					adj[target] = make(map[int]struct{})
				}

				adj[source][target] = struct{}{}
				adj[target][source] = struct{}{}
			}
		}
	}

	ret := make(map[types.NodeID][]types.NodeView, n)

	for i := range n {
		if len(adj[i]) == 0 {
			continue
		}

		out := make([]types.NodeView, 0, len(adj[i]))
		for target := range adj[i] {
			out = append(out, snapshots[target].view)
		}

		// With unique IDs each position owns its key, so the slice can be
		// assigned directly. Appending is for two positions sharing an ID:
		// the old scan listed the peer twice, and assigning would keep only
		// the last. [TestPeerMapDuplicateNodeIDMatchesOldScan] covers both.
		if prev, ok := ret[snapshots[i].id]; ok {
			ret[snapshots[i].id] = append(prev, out...)
		} else {
			ret[snapshots[i].id] = out
		}
	}

	return ret
}
