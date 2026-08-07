package v2

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// peerIDSets reduces a peer map to node ID -> set of peer IDs.
//
// Peer lists are compared as sets rather than slices because the two
// implementations order them differently by construction and both orders are
// correct: the pair scan appends in ascending-i order, while the indexed path
// iterates a Go map. Nothing downstream depends on peer order.
func peerIDSets(
	peerMap map[types.NodeID][]types.NodeView,
) map[types.NodeID]map[types.NodeID]bool {
	out := make(map[types.NodeID]map[types.NodeID]bool, len(peerMap))

	for id, peers := range peerMap {
		set := make(map[types.NodeID]bool, len(peers))
		for _, p := range peers {
			set[p.ID()] = true
		}

		out[id] = set
	}

	return out
}

// sortedIDs returns the members of set in ascending order, for stable
// failure messages.
func sortedIDs(set map[types.NodeID]bool) []types.NodeID {
	ids := make([]types.NodeID, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	return ids
}

// peerNames returns the given names of id's peers, sorted.
//
// Absolute assertions in this file name nodes rather than count them, so a
// failure says which node appeared or vanished instead of only that the total
// moved.
func peerNames(
	peerMap map[types.NodeID][]types.NodeView,
	id types.NodeID,
) []string {
	out := make([]string, 0, len(peerMap[id]))
	for _, p := range peerMap[id] {
		out = append(out, p.GivenName())
	}

	slices.Sort(out)

	return out
}

// maxReportedNodes caps per-case failure output. A divergence affecting every
// node of the largest fleets [TestPeerMapDifferentialRandomized] generates
// would otherwise print hundreds of lines.
const maxReportedNodes = 10

// assertSamePeerSets fails t unless want and got describe identical peer
// relationships, and unless got is internally well-formed.
//
// want comes from the reference copy of the old scan; got is the new code.
func assertSamePeerSets(
	t *testing.T,
	ctx string,
	want, got map[types.NodeID][]types.NodeView,
) {
	t.Helper()

	wantSets, gotSets := peerIDSets(want), peerIDSets(got)

	// Union of keys, so a node present in only one map is reported rather
	// than silently ignored.
	keys := make(map[types.NodeID]bool, len(wantSets)+len(gotSets))
	for id := range wantSets {
		keys[id] = true
	}

	for id := range gotSets {
		keys[id] = true
	}

	reported := 0

	for _, id := range sortedIDs(keys) {
		w, inWant := wantSets[id]
		g, inGot := gotSets[id]

		// The indexed build must not emit a present-but-empty peer list: it
		// skips nodes with no peers entirely, so such an entry would be a
		// behaviour change even though it carries no peers.
		//
		// Only got is checked. want comes from the frozen oracle, which
		// creates a key only when it appends, so the same check against it
		// cannot fire whatever the code under test does.
		if inGot && len(g) == 0 {
			t.Errorf("%s: node %d present in indexed output with an empty peer list", ctx, id)
		}

		if !inWant {
			t.Errorf("%s: node %d has peers %v in indexed output, missing from old scan",
				ctx, id, sortedIDs(g))

			continue
		}

		if !inGot {
			t.Errorf("%s: node %d has peers %v in the old scan, missing from indexed",
				ctx, id, sortedIDs(w))

			continue
		}

		var missing, extra []types.NodeID

		for peer := range w {
			if !g[peer] {
				missing = append(missing, peer)
			}
		}

		for peer := range g {
			if !w[peer] {
				extra = append(extra, peer)
			}
		}

		if len(missing) == 0 && len(extra) == 0 {
			continue
		}

		reported++
		if reported > maxReportedNodes {
			continue
		}

		slices.Sort(missing)
		slices.Sort(extra)

		t.Errorf("%s: node %d peer set diverges\n"+
			"  missing from indexed (old scan says they are peers): %v\n"+
			"  extra in indexed (old scan says they are NOT peers): %v\n"+
			"  old scan: %v\n"+
			"  indexed: %v",
			ctx, id, missing, extra, sortedIDs(w), sortedIDs(g))
	}

	if reported > maxReportedNodes {
		t.Errorf("%s: ... and %d further diverging nodes not shown",
			ctx, reported-maxReportedNodes)
	}

	assertWellFormed(t, ctx, got)
}

// assertWellFormed checks invariants of the indexed output that comparing peer
// ID sets cannot see: a peer listed twice, or a node listing itself.
//
// It does not check that a peer resolved to the right node record: any check
// here would build its own ID -> node map and collide exactly as a buggy
// implementation's would. [TestPeerMapDuplicateNodeIDMatchesOldScan] compares
// the emitted records instead.
func assertWellFormed(
	t *testing.T,
	ctx string,
	got map[types.NodeID][]types.NodeView,
) {
	t.Helper()

	for id, peers := range got {
		seen := make(map[types.NodeID]bool, len(peers))

		for _, p := range peers {
			if seen[p.ID()] {
				t.Errorf("%s: node %d lists peer %d more than once",
					ctx, id, p.ID())
			}

			seen[p.ID()] = true

			if p.ID() == id {
				t.Errorf("%s: node %d lists itself as a peer", ctx, id)
			}
		}
	}
}

// stripPolicySelfTests removes the top-level "tests" and "sshTests" blocks
// from a captured policy.
//
// [unmarshalPolicy] rejects a whole policy when a tests entry is malformed,
// and the corpus deliberately holds policies built to violate those shape
// rules — so it is the tests block, not the ACL, that stops them compiling.
// Stripping recovers 23 otherwise valid policies, 20 from policytest_results.
//
// Filter compilation never reads these keys, so removing them cannot change
// the matchers under comparison. A policy that is not plain JSON is returned
// unchanged and the caller's compile step decides.
func stripPolicySelfTests(t *testing.T, policyJSON []byte) []byte {
	t.Helper()

	var raw map[string]any

	err := json.Unmarshal(policyJSON, &raw)
	if err != nil {
		return policyJSON
	}

	_, hasTests := raw["tests"]
	_, hasSSHTests := raw["sshTests"]

	if !hasTests && !hasSSHTests {
		return policyJSON
	}

	delete(raw, "tests")
	delete(raw, "sshTests")

	stripped, err := json.Marshal(raw)
	if err != nil {
		return policyJSON
	}

	return stripped
}

// TestPeerMapDifferentialCorpus is the gate on the indexed peer-map build. It
// asserts that [BuildPeerMapIndexed] derives exactly the peer relationships
// [BuildPeerMapPairScan] derives, for every policy under testdata/.
//
// A divergence here is silent, not a crash. A missing peer breaks
// connectivity the policy allows. An extra one does not disclose the peer
// itself — buildTailPeers re-runs policy.ReduceNodes over whatever ListPeers
// returns, recomputing the same relation — but its owner's user profile
// reaches the viewer, because WithUserProfiles is handed the unreduced list.
//
// Per-node-filter policies are included: 30 of the 84 still carry a non-empty
// global filter, so the comparison is real for those and costs nothing extra.
//
// The two subtests here are ordered, not parallel: "coverage floors" reads
// counters that "policies" fills in, so it must not start until that returns.
//
//nolint:tparallel // ordered subtests, see above
func TestPeerMapDifferentialCorpus(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join("testdata", "*", "*.hujson"))
	require.NoError(t, err, "failed to glob corpus")
	require.NotEmpty(t, files, "no corpus files found under testdata/")

	var built, skipped, perNode, fastPath, peerEntries atomic.Int64

	// Wrapped in a subtest so every parallel case below has finished before
	// the floors run, and so the floors carry a name of their own. t.Cleanup
	// would also wait, and does report the assertion and its message, but it
	// attributes them to the parent — a reader seeing
	// TestPeerMapDifferentialCorpus fail looks for a diverging policy.
	// "coverage floors" says which of the two it was.
	t.Run("policies", func(t *testing.T) {
		for _, file := range files {
			name := filepath.Base(filepath.Dir(file)) + "/" +
				strings.TrimSuffix(filepath.Base(file), ".hujson")

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				c, err := testcapture.Read(file)
				require.NoError(t, err, "failed to read %s", file)

				users, nodes := buildRoutesUsersAndNodes(t, c.Topology)
				require.NotEmpty(t, nodes, "%s: topology is empty", file)

				sl := nodes.ViewSlice()

				// Not gated on c.Error: that flag records that the
				// Tailscale SaaS API rejected the policy, which says
				// nothing about whether headscale accepts it. Those odd
				// shapes are worth differentiating when they do compile.
				pm, err := NewPolicyManager(
					stripPolicySelfTests(t, convertPolicyUserEmails(c.Input.FullPolicy)),
					users, sl,
				)
				if err != nil {
					skipped.Add(1)
					t.Skipf("policy does not compile under headscale: %v", err)
				}

				built.Add(1)

				if pm.needsPerNodeFilter {
					perNode.Add(1)
				} else {
					fastPath.Add(1)
				}

				want := BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl))
				got := BuildPeerMapIndexed(sl, pm.matchers)

				// Counted on got, not want: the floor exists to prove the
				// comparisons were not empty, and want comes from the old
				// scan. If the indexed build collapsed to nothing, counting
				// want would still report a healthy total.
				total := 0
				for _, peers := range got {
					total += len(peers)
				}

				peerEntries.Add(int64(total))

				assertSamePeerSets(t,
					fmt.Sprintf("%s [%s] matchers=%d", c.TestID, file, len(pm.matchers)),
					want, got)

				// Exercises the production entry point, so the locking and
				// the path branch run too. It cannot tell whether BuildPeerMap
				// still uses the index — a reverted one would agree with the
				// reference by construction, the reference being that scan.
				// TestPeerMapDuplicateNodeIDMatchesOldScan carries that.
				if !pm.needsPerNodeFilter {
					assertSamePeerSets(t,
						fmt.Sprintf("%s [%s] BuildPeerMap-vs-reference", c.TestID, file),
						want, pm.BuildPeerMap(sl))
				}

				// Check that stripPolicySelfTests did not change what is under
				// test: whenever the unmodified policy also compiles, it must
				// compile to the same number of matchers. 70 corpus files
				// reach this meaningfully; elsewhere there is no tests block
				// to strip and the two managers are built from identical
				// bytes.
				unstripped, err := NewPolicyManager(
					convertPolicyUserEmails(c.Input.FullPolicy), users, sl,
				)
				if err == nil {
					require.Len(t, pm.matchers, len(unstripped.matchers),
						"%s: stripping tests/sshTests changed the matcher count", c.TestID)
				}
			})
		}
	})

	// Coverage is asserted, not merely logged. Logging it is not enough: a
	// t.Logf is invisible without -v, and a differential that compared nothing
	// at all would still print a healthy-looking line and pass. So the numbers
	// below are floors, deliberately well under the real values (780 compiled,
	// 47k peer entries at the time of writing) so adding or removing a few
	// testdata/ files does not trip them, but far above zero.
	t.Run("coverage floors", func(t *testing.T) {
		t.Logf("corpus coverage: %d files, %d policies compiled "+
			"(%d global-filter, %d per-node-filter), %d skipped "+
			"(policy rejected by headscale); %d peer relationships compared",
			len(files), built.Load(), fastPath.Load(), perNode.Load(),
			skipped.Load(), peerEntries.Load())

		require.Greater(t, built.Load(), int64(600),
			"far too few corpus policies compiled — the gate is not testing what it claims")
		require.Greater(t, fastPath.Load(), int64(500),
			"too few policies exercised the global-filter path the patch changes")
		require.Greater(t, peerEntries.Load(), int64(20_000),
			"corpus produced almost no peer relationships — comparisons were empty, so nothing was proven")
	})
}

// TestIndexedEquivalence is the human-legible smoke test for the indexed
// peer-map build: one hub-and-spoke tailnet of the shape this optimisation was
// written for, with both implementations called directly.
//
// [TestPeerMapDifferentialCorpus] is what actually gates the optimisation. This
// test earns its place by being readable — if it fails, the shape of the
// breakage is obvious from the fan-out numbers, whereas a corpus failure names
// a policy you then have to go and read.
func TestIndexedEquivalence(t *testing.T) {
	t.Parallel()

	const (
		spokes = 500
		hubs   = 7 // the hub count from the deployment this was measured against
	)

	users := []types.User{{Model: gorm.Model{ID: 1}, Name: "boen"}}
	nodes := buildFleet(spokes, hubs)
	sl := views.SliceOf(nodes)

	pm, err := NewPolicyManager([]byte(hubSpokePolicy), users, sl)
	require.NoError(t, err, "hub-and-spoke policy must compile")
	require.False(t, pm.needsPerNodeFilter,
		"hub-and-spoke policy must stay on the global-filter fast path")

	want := BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl))
	got := BuildPeerMapIndexed(sl, pm.matchers)

	assertSamePeerSets(t,
		fmt.Sprintf("hub-and-spoke spokes=%d hubs=%d matchers=%d",
			spokes, hubs, len(pm.matchers)),
		want, got)

	// buildFleet lays out hubs as IDs 1..hubs, then spokes.
	isHub := func(id types.NodeID) bool { return uint64(id) <= uint64(hubs) }

	// Fan-out is the property that makes hub-and-spoke worth deploying: a
	// spoke's netmap must stay bounded by the hub count however large the
	// fleet grows.
	// Spokes are reachable only from hubs, so each spoke sees exactly the
	// hubs and no other spoke.
	//
	// Both tiers are checked. Skipping the hubs would leave hub-to-hub
	// visibility unasserted, and nothing else in this package would notice a
	// change that made the source tier mutually visible.
	for id, peers := range got {
		if isHub(id) {
			require.Lenf(t, peers, spokes,
				"hub %d must see exactly the %d spokes, and no other hub",
				id, spokes)

			for _, p := range peers {
				require.Falsef(t, isHub(p.ID()),
					"hub %d can see hub %d — nothing grants hub-to-hub",
					id, p.ID())
			}

			continue
		}

		require.Lenf(t, peers, hubs,
			"spoke %d must see exactly the %d hubs", id, hubs)

		for _, p := range peers {
			require.Truef(t, isHub(p.ID()),
				"spoke %d can see spoke %d — hub-and-spoke isolation broken",
				id, p.ID())
		}
	}

	// Every spoke must actually appear, otherwise the fan-out loop above
	// could pass by covering nothing.
	require.Len(t, got, spokes+hubs, "every node must have peers")
}

// randSrcVocab and randDstVocab are the source and destination terms the
// randomized differential draws from. They are chosen to reach every way
// [types.NodeView.CanAccessWithRoutes] can say yes: identity sources (tags,
// users, groups, wildcard, autogroup:member), subnet prefixes as both source
// and destination (subnet-router-as-identity), a bare Tailscale IP
// destination, and
// autogroup:internet, which is the only way to reach the
// dstIsExit && DestsIsTheInternet() branch.
var (
	randSrcVocab = []string{
		`"tag:a"`, `"tag:b"`, `"tag:c"`,
		`"group:eng"`,
		`"u1@example.com"`, `"u2@example.com"`,
		`"*"`,
		`"autogroup:member"`,
		`"10.99.0.0/24"`, `"10.99.1.0/24"`,
	}

	randDstVocab = []string{
		`"tag:a"`, `"tag:b"`, `"tag:c"`,
		`"u1@example.com"`,
		`"*"`,
		`"autogroup:internet"`,
		`"10.99.0.0/24"`, `"10.99.2.0/24"`,
		`"100.64.0.3"`,
	}
)

// genRandomFleet deterministically derives a policy and node fleet from seed.
//
// The generator is seeded and reproducible on purpose: a failure prints its
// seed so the exact fleet can be rebuilt in isolation. That rules out a
// cryptographic source, hence the gosec exemption.
func genRandomFleet(seed uint64) (string, types.Users, types.Nodes) {
	rng := rand.New(rand.NewPCG(seed, 0x9E3779B97F4A7C15)) //nolint:gosec // reproducibility is the point

	users := types.Users{
		{Model: gorm.Model{ID: 1}, Name: "u1", Email: "u1@example.com"},
		{Model: gorm.Model{ID: 2}, Name: "u2", Email: "u2@example.com"},
		{Model: gorm.Model{ID: 3}, Name: "u3", Email: "u3@example.com"},
	}

	// Mostly small fleets, with a minority large enough to exercise the
	// per-matcher lists and the pair writing at scale.
	size := 2 + rng.IntN(38)
	if rng.IntN(5) == 0 {
		size = 2 + rng.IntN(198)
	}

	tags := []string{"tag:a", "tag:b", "tag:c"}
	nodes := make(types.Nodes, 0, size)

	for i := range size {
		id := uint64(i + 1)

		v4 := netip.AddrFrom4([4]byte{100, 64, byte(id >> 8 & 0xff), byte(id & 0xff)})
		v6 := netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0::%x", id))

		n := &types.Node{
			ID:        types.NodeID(id),
			Hostname:  fmt.Sprintf("n%d", id),
			GivenName: fmt.Sprintf("n%d", id),
			IPv4:      &v4,
			IPv6:      &v6,
			Hostinfo:  &tailcfg.Hostinfo{},
		}

		// Tags XOR user ownership (see AGENTS.md): a node is either
		// tagged or user-owned, never both.
		if rng.IntN(2) == 0 {
			n.Tags = types.Strings{tags[rng.IntN(len(tags))]}
		} else {
			u := &users[rng.IntN(len(users))]
			n.User = u
			n.UserID = &u.ID
		}

		switch {
		case rng.IntN(7) == 0:
			// Exit node. Approval is required for IsExitNode.
			exits := []netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"),
				netip.MustParsePrefix("::/0"),
			}
			n.Hostinfo.RoutableIPs = exits
			n.ApprovedRoutes = exits

		case rng.IntN(5) == 0:
			// Subnet router. Half advertise without approval, which
			// must NOT confer the subnet source identity.
			route := netip.MustParsePrefix(
				fmt.Sprintf("10.99.%d.0/24", rng.IntN(4)),
			)
			n.Hostinfo.RoutableIPs = []netip.Prefix{route}

			if rng.IntN(2) == 0 {
				n.ApprovedRoutes = []netip.Prefix{route}
			}
		}

		nodes = append(nodes, n)
	}

	grants := make([]string, 0, 12)
	for range 1 + rng.IntN(12) {
		grants = append(grants, fmt.Sprintf(
			`{"src": [%s], "dst": [%s], "ip": ["*"]}`,
			randSrcVocab[rng.IntN(len(randSrcVocab))],
			randDstVocab[rng.IntN(len(randDstVocab))],
		))
	}

	policy := fmt.Sprintf(`{
  "groups": {"group:eng": ["u1@example.com", "u2@example.com"]},
  "tagOwners": {
    "tag:a": ["u1@example.com"],
    "tag:b": ["u1@example.com"],
    "tag:c": ["u1@example.com"]
  },
  "grants": [%s]
}`, strings.Join(grants, ",\n    "))

	return policy, users, nodes
}

// TestRouteAndExitFanout asserts absolute peer names for a fleet with an exit
// node, a subnet router, unapproved imitators of both, and three matchers.
//
// Every differential test here is blind to a change in code BOTH
// implementations call: they widen or narrow together and still agree. Only
// absolute assertions catch that — this test and the want maps in
// [TestPeerMapDifferentialEdgeCases]. [TestIndexedEquivalence] asserts counts
// too, but its fleet has no routes and no exit nodes.
//
// Forcing DestsIsTheInternet true fails this test and nothing else in the
// package. The other four predicate mutations it covers — route approval
// ignored by IsExitNode or SubnetRoutes, DestsOverlapsPrefixes or
// SrcsOverlapsPrefixes forced false — are caught outside this file too, by a
// set that shifts with exactly where you break them. Within this file, the
// unapproved subnet router below is what catches SubnetRoutes ignoring
// approval.
func TestRouteAndExitFanout(t *testing.T) {
	t.Parallel()

	users := types.Users{{Model: gorm.Model{ID: 1}, Name: "u1", Email: "u1@example.com"}}

	// Three grants, three mechanisms, one reachable node each: the exit node
	// only via autogroup:internet, the subnet router only via its advertised
	// prefix as a destination, and the plain node only via that same prefix as
	// a source identity.
	const policy = `{
		"tagOwners": {
			"tag:eng":    ["u1@example.com"],
			"tag:sre":    ["u1@example.com"],
			"tag:exit":   ["u1@example.com"],
			"tag:router": ["u1@example.com"],
			"tag:plain":  ["u1@example.com"]
		},
		"grants": [
			{"src": ["tag:eng"],       "dst": ["autogroup:internet"], "ip": ["*"]},
			{"src": ["tag:sre"],       "dst": ["10.99.0.0/24"],       "ip": ["*"]},
			{"src": ["10.99.0.0/24"],  "dst": ["tag:plain"],          "ip": ["*"]}
		]
	}`

	// approved routes are advertised AND approved, so they confer identity.
	// advertised routes are advertised only: SubnetRoutes and IsExitNode both
	// intersect against ApprovedRoutes, so these must confer nothing.
	mk := func(id uint64, name, tag string, approved, advertised []string) *types.Node {
		v4 := netip.AddrFrom4([4]byte{100, 64, 0, byte(id & 0xff)})
		v6 := netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0::%x", id))

		n := &types.Node{
			ID:        types.NodeID(id),
			Hostname:  name,
			GivenName: name,
			IPv4:      &v4,
			IPv6:      &v6,
			Tags:      types.Strings{tag},
			Hostinfo:  &tailcfg.Hostinfo{},
		}

		for _, r := range approved {
			p := netip.MustParsePrefix(r)
			n.Hostinfo.RoutableIPs = append(n.Hostinfo.RoutableIPs, p)
			n.ApprovedRoutes = append(n.ApprovedRoutes, p)
		}

		for _, r := range advertised {
			n.Hostinfo.RoutableIPs = append(
				n.Hostinfo.RoutableIPs, netip.MustParsePrefix(r))
		}

		return n
	}

	exitRoutes := []string{"0.0.0.0/0", "::/0"}
	subnet := []string{"10.99.0.0/24"}

	nodes := types.Nodes{
		mk(1, "eng", "tag:eng", nil, nil),
		mk(2, "exit", "tag:exit", exitRoutes, nil),
		mk(3, "router", "tag:router", subnet, nil),
		mk(4, "plain", "tag:plain", nil, nil),
		mk(5, "sre", "tag:sre", nil, nil),
		// Same tags as the two nodes above, same advertised routes, but
		// unapproved. Both must stay invisible.
		mk(6, "exit-unapproved", "tag:exit", nil, exitRoutes),
		mk(7, "router-unapproved", "tag:router", nil, subnet),
	}
	sl := nodes.ViewSlice()

	pm, err := NewPolicyManager([]byte(policy), users, sl)
	require.NoError(t, err)
	require.Len(t, pm.matchers, 3,
		"distinct source sets, so the three grants must not merge")

	got := BuildPeerMapIndexed(sl, pm.matchers)

	assertSamePeerSets(t, "route and exit fan-out",
		BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl)), got)

	name := func(id types.NodeID) []string { return peerNames(got, id) }

	// Each grant reaches exactly one node, by a different mechanism. Widening
	// any of the three identity tests adds a peer to one of these lists.
	require.Equal(t, []string{"exit"}, name(1),
		"the internet grant must reach the approved exit node and nothing else")
	require.Equal(t, []string{"eng"}, name(2),
		"exit node sees the engineer")
	require.Equal(t, []string{"router"}, name(5),
		"the prefix grant must reach the approved subnet router and nothing else")
	require.Equal(t, []string{"plain", "sre"}, name(3),
		"the router is a destination for sre and, via the same prefix as a "+
			"source identity, reaches the plain node")
	require.Equal(t, []string{"router"}, name(4),
		"the plain node is reachable only from the approved subnet router")

	// The unapproved pair advertise the same routes as nodes 2 and 3 and carry
	// the same tags. Only approval separates them, so if either appears the
	// approval gate is gone.
	require.NotContains(t, got, types.NodeID(6),
		"an unapproved exit route must not confer the exit-node identity")
	require.NotContains(t, got, types.NodeID(7),
		"an unapproved subnet route must not confer the subnet-router identity")

	require.Len(t, got, 5, "exactly five nodes have peers")
}

// TestPeerMapDifferentialRandomized differentiates the two implementations
// over deterministically generated policies and fleets.
//
// It exists because the testdata/ policies [TestPeerMapDifferentialCorpus]
// runs are small in every dimension — no topology exceeds 15 nodes and no
// policy compiles to more than six matchers — so
// nothing there exercises slice and map growth, or a fleet big enough for the
// per-matcher source and target lists to cost anything. Failures print the
// seed, so any counterexample is reproducible in isolation.
func TestPeerMapDifferentialRandomized(t *testing.T) {
	t.Parallel()

	const seeds = 400

	var built, skipped, withPeers, peerEntries, maxFleet int

	for seed := range uint64(seeds) {
		policy, users, nodes := genRandomFleet(seed)
		sl := nodes.ViewSlice()

		pm, err := NewPolicyManager([]byte(policy), users, sl)
		if err != nil {
			skipped++

			continue
		}

		built++

		want := BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl))
		got := BuildPeerMapIndexed(sl, pm.matchers)

		assertSamePeerSets(t,
			fmt.Sprintf("seed=%d nodes=%d matchers=%d", seed, len(nodes), len(pm.matchers)),
			want, got)

		if t.Failed() {
			t.Logf("failing policy for seed %d:\n%s", seed, policy)

			return
		}

		if len(want) > 0 {
			withPeers++
		}

		// Counted on got, as [TestPeerMapDifferentialCorpus] does: the floor
		// exists to prove the comparisons were not empty, and want comes from
		// the old scan.
		for _, peers := range got {
			peerEntries += len(peers)
		}

		maxFleet = max(maxFleet, len(nodes))
	}

	t.Logf("randomized differential: %d/%d seeds compiled, %d skipped; "+
		"%d seeds produced peers, %d peer-entries total, largest fleet %d nodes",
		built, seeds, skipped, withPeers, peerEntries, maxFleet)

	require.Positive(t, built, "no randomized policy compiled — generator is broken")

	// Both implementations agreeing that nothing can see anything would
	// satisfy the differential while testing nothing, so require that the
	// generated policies produce peers and reach fleet sizes the corpus
	// topologies never do.
	require.Greater(t, withPeers, seeds/2,
		"most seeds must produce a non-empty peer map, or the test proves nothing")
	// 653,848 at the time of writing, so the floor leaves room for ordinary
	// generator tuning without letting a collapse through.
	require.Greater(t, peerEntries, 300_000,
		"generated fleets must emit a substantial number of peer relationships")
	require.Greater(t, maxFleet, 100,
		"generator must reach fleet sizes beyond the corpus topologies")
}

// TestPeerMapDifferentialEdgeCases covers the structural cases that
// [TestPeerMapDifferentialCorpus] and [TestPeerMapDifferentialRandomized]
// reach only incidentally. Those two run over every policy under testdata/ and
// over fleets from [genRandomFleet], so a failure points at a file or a seed
// and leaves the cause to be worked out. Each case below carries a mechanism
// string saying what breaking it would mean.
func TestPeerMapDifferentialEdgeCases(t *testing.T) {
	t.Parallel()

	users := types.Users{
		{Model: gorm.Model{ID: 1}, Name: "u1", Email: "u1@example.com"},
		{Model: gorm.Model{ID: 2}, Name: "u2", Email: "u2@example.com"},
	}

	// mk builds a node with the given tag (empty for user-owned), optional
	// advertised+approved routes.
	mk := func(id uint64, tag string, user *types.User, routes ...string) *types.Node {
		v4 := netip.AddrFrom4([4]byte{100, 64, byte(id >> 8 & 0xff), byte(id & 0xff)})
		v6 := netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0::%x", id))

		n := &types.Node{
			ID:        types.NodeID(id),
			Hostname:  fmt.Sprintf("n%d", id),
			GivenName: fmt.Sprintf("n%d", id),
			IPv4:      &v4,
			IPv6:      &v6,
			Hostinfo:  &tailcfg.Hostinfo{},
		}

		if tag != "" {
			n.Tags = types.Strings{tag}
		} else if user != nil {
			n.User = user
			n.UserID = &user.ID
		}

		for _, r := range routes {
			p := netip.MustParsePrefix(r)
			n.Hostinfo.RoutableIPs = append(n.Hostinfo.RoutableIPs, p)
			n.ApprovedRoutes = append(n.ApprovedRoutes, p)
		}

		return n
	}

	const tagOwners = `"tagOwners": {
		"tag:a": ["u1@example.com"],
		"tag:b": ["u1@example.com"],
		"tag:c": ["u1@example.com"]
	}`

	tests := []struct {
		name   string
		policy string
		nodes  types.Nodes
		// want is the whole expected peer map: node ID -> sorted peer given
		// names. A node absent from want must be absent from the peer map.
		//
		// Without this the table asserts only that the two implementations
		// agree, and they agree perfectly when both produce nothing — the
		// entire table passes with both stubbed to return an empty map.
		want map[uint64][]string
		// mechanism documents what breaking this test would mean.
		mechanism string
	}{
		{
			name: "overlapping matchers accumulate",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["tag:a"], "dst": ["tag:b"], "ip": ["*"]},
					{"src": ["tag:a"], "dst": ["tag:c"], "ip": ["*"]},
					{"src": ["tag:b"], "dst": ["tag:c"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil), mk(2, "tag:a", nil),
				mk(3, "tag:b", nil), mk(4, "tag:b", nil),
				mk(5, "tag:c", nil),
			},
			want: map[uint64][]string{
				1: {"n3", "n4", "n5"},
				2: {"n3", "n4", "n5"},
				3: {"n1", "n2", "n5"},
				4: {"n1", "n2", "n5"},
				5: {"n1", "n2", "n3", "n4"},
			},
			mechanism: "peers must add up across matchers, not be replaced by the last one",
		},
		{
			name: "isolated node absent from both maps",
			policy: `{` + tagOwners + `,
				"grants": [{"src": ["tag:a"], "dst": ["tag:b"], "ip": ["*"]}]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil),
				// tag:c appears in no grant.
				mk(3, "tag:c", nil),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "a node with no peers must be left out of the map entirely",
		},
		{
			name: "exit node via autogroup:internet",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["tag:a"], "dst": ["autogroup:internet"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil, "0.0.0.0/0", "::/0"),
				// Advertises an exit route but it is NOT approved,
				// so IsExitNode is false and it must stay invisible.
				func() *types.Node {
					n := mk(3, "tag:b", nil)
					n.Hostinfo.RoutableIPs = []netip.Prefix{
						netip.MustParsePrefix("0.0.0.0/0"),
						netip.MustParsePrefix("::/0"),
					}

					return n
				}(),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "an approved exit route, and only an approved one, reaches autogroup:internet",
		},
		{
			// n2 approves the IPv4 exit route only, n3 the IPv6 one only,
			// n4 neither. n2 and n3 are exit nodes, n4 is not.
			name: "exit node approving one address family",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["tag:a"], "dst": ["autogroup:internet"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil, "0.0.0.0/0"),
				mk(3, "tag:b", nil, "::/0"),
				mk(4, "tag:b", nil),
			},
			want: map[uint64][]string{
				1: {"n2", "n3"}, 2: {"n1"}, 3: {"n1"},
			},
			mechanism: "one approved /0 makes an exit node, whichever family it is",
		},
		{
			// n2 is an exit node that also routes a subnet, n3 routes the
			// same subnet without an exit route. Only n2 is reachable.
			name: "exit node that also routes a subnet",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["tag:a"], "dst": ["autogroup:internet"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil, "0.0.0.0/0", "10.99.0.0/24"),
				mk(3, "tag:b", nil, "10.99.0.0/24"),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "a subnet route must not be mistaken for internet reachability",
		},
		{
			name: "subnet router as source identity",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["10.99.0.0/24"], "dst": ["tag:b"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil, "10.99.0.0/24"),
				mk(2, "tag:b", nil),
				mk(3, "tag:a", nil),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "a node counts as a source via its subnet route (issue #3157 shape)",
		},
		{
			name: "subnet router as destination",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["tag:a"], "dst": ["10.99.0.0/24"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil, "10.99.0.0/24"),
				mk(3, "tag:b", nil),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "a node counts as a target via its subnet route",
		},
		{
			name: "subnet to subnet, both identities via routes",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["10.99.0.0/24"], "dst": ["10.99.1.0/24"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil, "10.99.0.0/24"),
				mk(2, "tag:b", nil, "10.99.1.0/24"),
				mk(3, "tag:c", nil, "10.99.2.0/24"),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "source and target both matched via subnet routes at once",
		},
		{
			// n2 routes two subnets and only the second is named, once as a
			// destination and once as a source. Every other node in this file
			// routes at most one subnet, so testing only the first prefix of
			// the list passes everything else.
			name: "second of two subnet routes is the one that matches",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["tag:a"], "dst": ["10.99.1.0/24"], "ip": ["*"]},
					{"src": ["10.99.1.0/24"], "dst": ["tag:c"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil, "10.99.0.0/24", "10.99.1.0/24"),
				mk(3, "tag:c", nil),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1", "n3"}, 3: {"n2"},
			},
			mechanism: "every subnet route is tested, not just the first",
		},
		{
			name: "wildcard mesh",
			policy: `{` + tagOwners + `,
				"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil), mk(2, "", &users[0]),
				mk(3, "tag:b", nil), mk(4, "", &users[1]),
			},
			want: map[uint64][]string{
				1: {"n2", "n3", "n4"},
				2: {"n1", "n3", "n4"},
				3: {"n1", "n2", "n4"},
				4: {"n1", "n2", "n3"},
			},
			mechanism: "everyone reaches everyone; every node is both a source and a target",
		},
		{
			name: "deny all",
			policy: `{` + tagOwners + `,
				"grants": []
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil), mk(2, "tag:b", nil),
			},
			want:      nil,
			mechanism: "zero matchers must yield an empty map, not a nil-deref",
		},
		{
			name: "single node fleet",
			policy: `{` + tagOwners + `,
				"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
			}`,
			nodes:     types.Nodes{mk(1, "tag:a", nil)},
			want:      nil,
			mechanism: "no pairs exist; self-pair must be skipped",
		},
		{
			name: "user owned both directions",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["u1@example.com"], "dst": ["tag:a"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "", &users[0]),
				mk(2, "", &users[1]),
				mk(3, "tag:a", nil),
			},
			want: map[uint64][]string{
				1: {"n3"}, 3: {"n1"},
			},
			mechanism: "asymmetric grant must still yield mutual visibility",
		},
		{
			// Every other fixture here names sources by tag, user, group or
			// IPv4 prefix, all of which resolve to a set holding the node's
			// IPv4 too — so testing only the first address would still pass.
			// This one is reachable ONLY by the IPv6 address.
			name: "source matched by its IPv6 address alone",
			policy: `{` + tagOwners + `,
				"grants": [
					{"src": ["fd7a:115c:a1e0::1"], "dst": ["tag:b"], "ip": ["*"]}
				]
			}`,
			nodes: types.Nodes{
				mk(1, "tag:a", nil),
				mk(2, "tag:b", nil),
				mk(3, "tag:a", nil),
			},
			want: map[uint64][]string{
				1: {"n2"}, 2: {"n1"},
			},
			mechanism: "SrcsContainsIPs must test every address a node has, not just the first",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sl := tt.nodes.ViewSlice()

			pm, err := NewPolicyManager([]byte(tt.policy), users, sl)
			require.NoError(t, err, "policy must compile")

			want := BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl))
			got := BuildPeerMapIndexed(sl, pm.matchers)

			assertSamePeerSets(t,
				fmt.Sprintf("%s (%s) matchers=%d", tt.name, tt.mechanism, len(pm.matchers)),
				want, got)

			// Absolute, so the case still means something when both
			// implementations break the same way.
			//
			// Len plus Contains per key is an exact key-set check. Len alone
			// would not be: a got holding the right NUMBER of wrong nodes
			// would pass it, and peerNames returns an empty slice for a key
			// that is missing entirely.
			require.Len(t, got, len(tt.want),
				"wrong number of nodes have peers")

			for id, wantPeers := range tt.want {
				require.Contains(t, got, types.NodeID(id),
					"node %d must appear in the peer map", id)
				require.Equal(t, wantPeers, peerNames(got, types.NodeID(id)),
					"node %d peer list", id)
			}
		})
	}
}

// TestPeerMapInvalidNodeViewPanicsInBoth asserts the shared precondition that
// all node views passed to the peer-map build are valid.
//
// It is tempting to assume the pair scan tolerates an invalid
// [types.NodeView], because [types.NodeView.CanAccessWithRoutes] guards on
// Valid(). It never gets that far: both implementations precompute per-node
// data first, and [types.NodeView.ID] is an unguarded dereference. That was
// already true upstream.
//
// Asserting both panic is the point: the optimisation must introduce neither a
// new crash nor a new tolerance. Callers only pass NodeStore snapshot entries,
// which are always valid.
func TestPeerMapInvalidNodeViewPanicsInBoth(t *testing.T) {
	t.Parallel()

	users := types.Users{{Model: gorm.Model{ID: 1}, Name: "u1", Email: "u1@example.com"}}

	mkNode := func(id uint64) *types.Node {
		v4 := netip.AddrFrom4([4]byte{100, 64, 0, byte(id & 0xff)})

		return &types.Node{
			ID:        types.NodeID(id),
			Hostname:  fmt.Sprintf("n%d", id),
			GivenName: fmt.Sprintf("n%d", id),
			IPv4:      &v4,
			Tags:      types.Strings{"tag:a"},
			Hostinfo:  &tailcfg.Hostinfo{},
		}
	}

	const policy = `{
		"tagOwners": {"tag:a": ["u1@example.com"]},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
	}`

	valid := types.Nodes{mkNode(1), mkNode(2), mkNode(3)}

	pm, err := NewPolicyManager([]byte(policy), users, valid.ViewSlice())
	require.NoError(t, err)

	// Splice a zero-value (invalid) NodeView into an otherwise valid slice.
	sl := views.SliceOf([]types.NodeView{
		mkNode(1).View(), {}, mkNode(2).View(), mkNode(3).View(),
	})

	require.Panics(t, func() { BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl)) },
		"upstream pair scan is expected to panic on an invalid node view")

	require.Panics(t, func() { BuildPeerMapIndexed(sl, pm.matchers) },
		"indexed build must fail the same way as upstream, not silently tolerate")

	require.Panics(t, func() { pm.BuildPeerMap(sl) },
		"BuildPeerMap must panic too, wherever it happens to dereference first")
}

// TestIndexedPeerMapIsSelected fails if the old 565fd254 fallback ships.
//
// It is a bare assertion on the constant because no behavioural test can do
// the job on its own: the two implementations agree on every input the
// contract allows, so the differential cannot tell which one BuildPeerMap ran.
// [TestPeerMapDuplicateNodeIDMatchesOldScan] catches it behaviourally, on the
// one input where they provably differ — but production never supplies that
// input, which makes that test the likelier of the two to be deleted. This one
// survives without it.
func TestIndexedPeerMapIsSelected(t *testing.T) {
	t.Parallel()

	require.True(t, useIndexedPeerMap,
		"useIndexedPeerMap must not ship false")
}

// TestPeerMapDuplicateNodeIDMatchesOldScan records how the two implementations
// treat duplicate node IDs: which parts agree, and the one part that does not.
//
// Production never supplies this input. NodeStore snapshots are keyed by node
// ID, so the slice they produce cannot hold two entries sharing one; the fleet
// below is built by hand.
//
// That makes the test look disposable. It is not. Duplicate IDs are the only
// input that tells a node's position in the slice apart from its ID, so this
// is the only test covering two lines of [BuildPeerMapIndexed]: the skip that
// compares IDs rather than positions, and the append that merges two positions
// sharing a key. Those two lines run on every call, and deleting this test
// deletes all coverage of them — with it skipped, breaking either one leaves
// the whole suite green.
//
// What agrees. For [A(1), B(2), B'(2)] the old scan skips the B/B' pair but
// visits each against A, giving ret[1] = [B, B'] and ret[2] = [A, A]. An
// earlier indexed build resolved peer IDs through a last-write-wins ID->index
// map, so it could emit the right node ID carrying another node's hostname and
// keys — which comparing ID sets cannot see, the ID being the one field that
// stays correct. Peers are tracked by position now, so this test compares
// records by name.
//
// What does not agree. The old scan keys its route precompute by ID too, so
// whichever duplicate is written last overwrites the other's subnet routes and
// exit status, changing which pairs match at all. Reproducing that would mean
// an ID-keyed route map
// and a lookup per node per matcher in the hot loop, to recreate behaviour no
// caller can ask for and that is worse anyway. Recorded as out of contract.
func TestPeerMapDuplicateNodeIDMatchesOldScan(t *testing.T) {
	t.Parallel()

	users := types.Users{{Model: gorm.Model{ID: 1}, Name: "u1", Email: "u1@example.com"}}

	mkNodeAt := func(id uint64, last byte, hostname string) *types.Node {
		v4 := netip.AddrFrom4([4]byte{100, 64, 0, last})

		return &types.Node{
			ID:        types.NodeID(id),
			Hostname:  hostname,
			GivenName: hostname,
			IPv4:      &v4,
			Tags:      types.Strings{"tag:a"},
			Hostinfo:  &tailcfg.Hostinfo{},
		}
	}

	const policy = `{
		"tagOwners": {"tag:a": ["u1@example.com"]},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
	}`

	a := mkNodeAt(1, 1, "a")
	b := mkNodeAt(2, 2, "b")
	bPrime := mkNodeAt(2, 3, "b-prime") // same ID as b, different IP

	sl := views.SliceOf([]types.NodeView{a.View(), b.View(), bPrime.View()})

	pm, err := NewPolicyManager([]byte(policy), users, views.SliceOf(
		[]types.NodeView{a.View(), b.View()},
	))
	require.NoError(t, err)

	pairScan := BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl))
	indexed := BuildPeerMapIndexed(sl, pm.matchers)

	// The old scan lists node 1 twice as a peer of node 2, once per duplicate
	// entry it was paired with. The indexed build must do the same.
	require.Len(t, pairScan[types.NodeID(2)], 2,
		"old scan is expected to list the peer once per duplicate entry")
	require.Len(t, indexed[types.NodeID(2)], 2,
		"indexed build must match the old scan, including multiplicity")

	// Full equality, including which view was emitted. Set comparison alone
	// would pass even if the wrong node record were handed back under the
	// right ID, which is the defect this test exists to catch.
	names := func(peers []types.NodeView) []string {
		out := make([]string, 0, len(peers))
		for _, p := range peers {
			out = append(out, p.GivenName())
		}

		slices.Sort(out)

		return out
	}

	for _, id := range []types.NodeID{1, 2} {
		require.Equal(t, names(pairScan[id]), names(indexed[id]),
			"node %d: indexed must emit the same node records as the old scan", id)
	}

	// Specifically: node 1's peers are the two distinct records b and
	// b-prime, not b twice or b-prime twice.
	require.Equal(t, []string{"b", "b-prime"}, names(pairScan[types.NodeID(1)]))
	require.Equal(t, []string{"b", "b-prime"}, names(indexed[types.NodeID(1)]))

	// The part that does not agree: give the duplicated ID different route
	// data and the two disagree on membership, not merely on multiplicity.
	t.Run("route data is not shared", func(t *testing.T) {
		t.Parallel()

		const routePolicy = `{
			"tagOwners": {"tag:a": ["u1@example.com"], "tag:b": ["u1@example.com"]},
			"grants": [{"src": ["10.99.0.0/24"], "dst": ["tag:b"], "ip": ["*"]}]
		}`

		plain := mkNodeAt(1, 1, "plain")
		plain.Tags = types.Strings{"tag:b"}

		router := mkNodeAt(2, 2, "router")
		router.Tags = types.Strings{"tag:a"}
		route := netip.MustParsePrefix("10.99.0.0/24")
		router.Hostinfo.RoutableIPs = []netip.Prefix{route}
		router.ApprovedRoutes = []netip.Prefix{route}

		// Same ID as router, but advertises nothing.
		notRouter := mkNodeAt(2, 3, "not-router")
		notRouter.Tags = types.Strings{"tag:a"}

		sl := views.SliceOf([]types.NodeView{
			plain.View(), notRouter.View(), router.View(),
		})

		pm, err := NewPolicyManager([]byte(routePolicy), users, views.SliceOf(
			[]types.NodeView{plain.View(), router.View()},
		))
		require.NoError(t, err)

		// The old scan's routeInfo[2] is whichever entry came last, so both
		// entries are treated as subnet routers and both reach the plain node.
		require.Len(t, BuildPeerMapPairScan(sl, pm.matchers, NewNodeRoutes(sl))[types.NodeID(1)], 2,
			"old scan is expected to apply one entry's route data to both")

		// The indexed build keeps route data per position, so only the entry
		// that actually advertises the route is a source.
		require.Equal(t, []string{"router"},
			names(BuildPeerMapIndexed(sl, pm.matchers)[types.NodeID(1)]),
			"indexed build keeps each entry's own routes")

		// And this is the wiring check for the whole change: BuildPeerMap
		// must produce the indexed answer here, not the old scan's. It is
		// the only input in the suite where the two provably differ, so it
		// is the only place a silent revert of the integration shows up.
		require.Equal(t, []string{"router"},
			names(pm.BuildPeerMap(sl)[types.NodeID(1)]),
			"BuildPeerMap must be wired to the indexed build")
	})
}
