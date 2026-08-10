// Command peermapbench times the peer-map build against the all-pairs scan it
// replaced, over a fixed grid of policies and fleet sizes.
//
//	go run ./cmd/peermapbench
//
// Two things decide the cost. One is how many pairs of nodes the policy lets
// see each other: the new build rules out whole groups at once, so it wins
// when few pairs are allowed and gains nothing when all of them are. The other
// is how many matchers the policy compiles to: the old scan stops at the first
// matcher that allows a pair and the new one walks them all, so extra matchers
// cost the new build more.
//
// Each policy has a variant that adds an exit node. Reaching a node because it
// is an exit node is a test the old scan repeats for every pair whose target
// is an exit node, where the new build runs it once per matcher. That extra
// work grows with the fleet while the scan around it grows with its square, so
// the variants separate from their base most on the smallest rows.
//
// Read the new column first: it is the side that still runs. The old/new ratio
// measures against code that no longer exists, so it rises fastest where the
// old side degrades fastest, which is not the same as the new side improving.
//
// The columns:
//
//	nodes      the whole fleet, sources and exit node included
//	matchers   what the policy compiled to, not the grant count: grants that
//	           share a source and a protocol merge into one
//	relations  entries in the peer map, counting both directions of a pair
//	runs       timed calls; each time column is the fastest of them
//	old/new    above 1.00 the new build wins
//	peak       the highest the heap reached during one further call
//	total      everything that same call allocated
//
// peak counts garbage not yet collected, so a total well above peak means most
// of what the call allocated it also freed. A * marks peak equal to total:
// nothing was freed while the call ran, so those two columns are one
// measurement rather than two. A row marked WORSE is one the new build loses
// on in at least one of the three ratios, memory included.
//
// The old side runs [v2.BuildPeerMapPairScan], a frozen copy of the code at
// 565fd254; its doc explains why the old side must not come from
// BuildPeerMap. The new side runs [v2.PolicyManager.BuildPeerMap]. Every row
// checks the two agree before reporting a time.
package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"time"

	v2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// Set here rather than inherited, so heap figures compare across runs and
// across machines. Both matter: the dense peak ratio swings widely with GOGC,
// and an inherited memory limit moves the times too. The limit only has to
// hold two copies of the largest peer map, which is what the agreement check
// builds.
const (
	gogc       = 100
	gomemlimit = 8 << 30
)

// sources stays fixed as the fleet grows, so the sparse rows stay sparse: a
// few nodes that may open connections against many that may not. Growing it
// with the fleet would make the peer map itself grow with the square of the
// fleet, hiding the very thing these rows exist to show.
//
// The value moves the sparse ratios directly, so raise it to match the tailnet
// you care about before quoting them. The new build visits sources times
// targets pairs per matcher while the old scan walks the same square either
// way, so five times the sources costs the new side roughly five times as much
// and the old side nothing.
const sources = 10

// samplePeriod is how often the heap is read during the memory call, which is
// a separate call from the timed ones. Each reading briefly pauses the
// program, so this is short enough to catch a spike partway through and long
// enough not to slow the call it is watching.
const samplePeriod = 200 * time.Microsecond

// The smallest size is dominated by fixed costs and is here only to show the
// small-fleet end; read its absolute times, not its ratio.
//
// Both stop at 1000, for different reasons. A dense policy allows every pair,
// so ten times the nodes is a hundred times the peer map, which runs into
// memory limits without showing anything the smaller size did not. A sparse
// policy is where the new build gains most and it stays cheap at ten thousand,
// but the old scan it is measured against does not: those rows alone cost more
// than every other row together. Raise sparseSizes when you want them.
var (
	sparseSizes = []int{10, 100, 1000}
	denseSizes  = []int{10, 100, 1000}
)

// shape is one policy under test. sparse gives the fleet an extra tier of
// [sources] nodes that may open connections; otherwise every node is both a
// source and a target. exit adds one more tier of a single tag:exit node, for
// the shapes that grant to autogroup:internet.
type shape struct {
	name    string
	sparse  bool
	exit    bool
	sizes   []int
	policy  string
	explain string
}

var shapes = []shape{
	{
		// The reverse grant adds no peer relationship: visibility is symmetric,
		// so the forward grant already has targets seeing sources. It is here
		// because operators write it anyway when targets must open connections
		// too, and because the extra matcher it compiles to costs the new build
		// something the old scan skips past.
		name:    "sources to targets",
		sparse:  true,
		sizes:   sparseSizes,
		explain: "sparse: sources and targets see each other, no target sees another target",
		policy: `{
  "tagOwners": {"tag:source": ["boen@"], "tag:target": ["boen@"]},
  "grants": [
    {"src": ["tag:source"], "dst": ["tag:target"],   "ip": ["*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"], "ip": ["*"]}
  ]
}`,
	},
	{
		// Nothing but the internet destination reaches this node. Its own
		// address is excluded from the internet range, and an exit route does
		// not count as a subnet route, so neither address test matches it.
		//
		// That destination is where the two implementations differ: the old
		// scan tests it for every pair whose target is an exit node, the new
		// build once per matcher. The three grants still compile to two
		// matchers, because the internet destination merges into the grant
		// that shares its source and protocol.
		name:    "sources to targets, with an exit node",
		sparse:  true,
		exit:    true,
		sizes:   sparseSizes,
		explain: "sparse, plus one tag:exit node the sources reach via autogroup:internet",
		policy: `{
  "tagOwners": {"tag:source": ["boen@"], "tag:target": ["boen@"], "tag:exit": ["boen@"]},
  "grants": [
    {"src": ["tag:source"], "dst": ["tag:target"],         "ip": ["*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"],       "ip": ["*"]},
    {"src": ["tag:source"], "dst": ["autogroup:internet"], "ip": ["*"]}
  ]
}`,
	},
	{
		name:    "sources to targets, split by protocol",
		sparse:  true,
		sizes:   sparseSizes,
		explain: "same access, split per protocol: 3x the matchers, identical peer map",
		policy: `{
  "tagOwners": {"tag:source": ["boen@"], "tag:target": ["boen@"]},
  "grants": [
    {"src": ["tag:source"], "dst": ["tag:target"],   "ip": ["tcp:*"]},
    {"src": ["tag:source"], "dst": ["tag:target"],   "ip": ["udp:*"]},
    {"src": ["tag:source"], "dst": ["tag:target"],   "ip": ["icmp:*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"], "ip": ["tcp:*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"], "ip": ["udp:*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"], "ip": ["icmp:*"]}
  ]
}`,
	},
	{
		name:    "sources to targets, split by protocol, with an exit node",
		sparse:  true,
		exit:    true,
		sizes:   sparseSizes,
		explain: "same, split per protocol: the internet dst merges into the per-protocol matchers",
		policy: `{
  "tagOwners": {"tag:source": ["boen@"], "tag:target": ["boen@"], "tag:exit": ["boen@"]},
  "grants": [
    {"src": ["tag:source"], "dst": ["tag:target"],         "ip": ["tcp:*"]},
    {"src": ["tag:source"], "dst": ["tag:target"],         "ip": ["udp:*"]},
    {"src": ["tag:source"], "dst": ["tag:target"],         "ip": ["icmp:*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"],       "ip": ["tcp:*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"],       "ip": ["udp:*"]},
    {"src": ["tag:target"],   "dst": ["tag:source"],       "ip": ["icmp:*"]},
    {"src": ["tag:source"], "dst": ["autogroup:internet"], "ip": ["tcp:*"]},
    {"src": ["tag:source"], "dst": ["autogroup:internet"], "ip": ["udp:*"]},
    {"src": ["tag:source"], "dst": ["autogroup:internet"], "ip": ["icmp:*"]}
  ]
}`,
	},
	{
		name:    "everyone to everyone",
		sizes:   denseSizes,
		explain: "dense, and the DEFAULT: a policy with neither acls nor grants behaves like this",
		policy: `{
  "tagOwners": {"tag:target": ["boen@"]},
  "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]
}`,
	},
	{
		name:    "everyone to everyone, with an exit node",
		exit:    true,
		sizes:   denseSizes,
		explain: "dense, plus an exit node the wildcard dst already covered, so it changes little",
		policy: `{
  "tagOwners": {"tag:target": ["boen@"], "tag:exit": ["boen@"]},
  "grants": [
    {"src": ["*"], "dst": ["*"],                   "ip": ["*"]},
    {"src": ["*"], "dst": ["autogroup:internet"],  "ip": ["*"]}
  ]
}`,
	},
	{
		name:    "everyone to everyone, split by protocol",
		sizes:   denseSizes,
		explain: "dense, split per protocol: the shape the indexed build is worst at",
		policy: `{
  "tagOwners": {"tag:target": ["boen@"]},
  "grants": [
    {"src": ["*"], "dst": ["*"], "ip": ["tcp:*"]},
    {"src": ["*"], "dst": ["*"], "ip": ["udp:*"]},
    {"src": ["*"], "dst": ["*"], "ip": ["icmp:*"]}
  ]
}`,
	},
	{
		name:    "everyone to everyone, split by protocol, with an exit node",
		exit:    true,
		sizes:   denseSizes,
		explain: "dense, split per protocol, plus an exit node the wildcard dst already covered",
		policy: `{
  "tagOwners": {"tag:target": ["boen@"], "tag:exit": ["boen@"]},
  "grants": [
    {"src": ["*"], "dst": ["*"],                  "ip": ["tcp:*"]},
    {"src": ["*"], "dst": ["*"],                  "ip": ["udp:*"]},
    {"src": ["*"], "dst": ["*"],                  "ip": ["icmp:*"]},
    {"src": ["*"], "dst": ["autogroup:internet"], "ip": ["tcp:*"]},
    {"src": ["*"], "dst": ["autogroup:internet"], "ip": ["udp:*"]},
    {"src": ["*"], "dst": ["autogroup:internet"], "ip": ["icmp:*"]}
  ]
}`,
	},
}

// errDisagree marks a peer-map mismatch, as opposed to a setup failure.
var errDisagree = errors.New("implementations disagree, refusing to report a time")

func main() {
	// Policy compilation logs at debug level; that is setup noise here.
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	debug.SetGCPercent(gogc)
	debug.SetMemoryLimit(gomemlimit)

	fmt.Printf("GOGC=%d GOMEMLIMIT=%dGiB GOMAXPROCS=%d  sources=%d (fixed)\n",
		gogc, gomemlimit>>30, runtime.GOMAXPROCS(0), sources)

	for _, sh := range shapes {
		fmt.Printf("\n%s\n  %s\n\n", sh.name, sh.explain)
		fmt.Printf("  %6s %8s %9s %5s | %8s %8s %8s | %10s %10s %8s | %9s %9s %8s\n",
			"nodes", "matchers", "relations", "runs",
			"old time", "new time", "old/new",
			"old peak", "new peak", "old/new",
			"old total", "new total", "old/new")

		for _, n := range sh.sizes {
			err := runRow(sh, n)
			if err != nil {
				fmt.Fprintf(os.Stderr, "peermapbench: %s/%d: %v\n", sh.name, n, err)
				os.Exit(1)
			}
		}
	}
}

func runRow(sh shape, nodes int) error {
	fleet := buildFleet(sh, nodes)
	sl := views.SliceOf(fleet)

	users := []types.User{{Model: gorm.Model{ID: 1}, Name: "boen", Email: "boen@"}}

	pm, err := v2.NewPolicyManager([]byte(sh.policy), users, sl)
	if err != nil {
		return fmt.Errorf("compiling policy: %w", err)
	}

	_, ms := pm.Filter()

	// The old side rebuilds its route data inside the timed call, because the
	// original did: that work sat above the pair loop but still inside the
	// function. Lifting it out here would understate the old side.
	oldScan := func() map[types.NodeID][]types.NodeView {
		return v2.BuildPeerMapPairScan(sl, ms, v2.NewNodeRoutes(sl))
	}

	// Agreement check first.
	newMap := pm.BuildPeerMap(sl)
	relations := countEntries(newMap)

	diff := comparePeerMaps(oldScan(), newMap)

	// Dropped before the timing loop. Going out of scope is not what frees a
	// value in Go, the last use is, and on the dense rows this map is large
	// enough that keeping it alive would shift the numbers below.
	newMap = nil //nolint:ineffassign,wastedassign // deliberate: see above

	runtime.GC()

	if diff != "" {
		return fmt.Errorf("%w: %s", errDisagree, diff)
	}

	reps := repsFor(len(fleet))

	oldRes := measure(reps, func() any { return oldScan() })
	newRes := measure(reps, func() any { return pm.BuildPeerMap(sl) })

	// Any column, not just time. The dense rows are where the new build costs
	// several times the heap while running about as fast, and a marker that
	// watched only the clock would let that through unannotated.
	note := ""
	if worseThanParity(oldRes.min, newRes.min) ||
		worseThanParity(oldRes.peak, newRes.peak) ||
		worseThanParity(oldRes.allocated, newRes.allocated) {
		note = "  WORSE"
	}

	fmt.Printf("  %6d %8d %9d %5d | %8s %8s %8s | %10s %10s %8s | %9s %9s %8s%s\n",
		len(fleet), len(ms), relations, reps,
		dur(oldRes.min), dur(newRes.min), ratio(oldRes.min, newRes.min),
		peakStr(oldRes), peakStr(newRes),
		ratio(oldRes.peak, newRes.peak),
		mib(oldRes.allocated), mib(newRes.allocated),
		ratio(oldRes.allocated, newRes.allocated),
		note)

	return nil
}

// repsFor trades sampling against runtime. Small fleets are cheap and noisy, so
// they get many runs. Nothing reaches the single-sample bucket at the current
// [sparseSizes] and [denseSizes]; it is there for a raised cap, where the old
// side dominates the run and repeating it buys nothing. The count is printed
// either way.
//
// The bounds are fleet sizes, not the sizes column: a sparse shape adds
// [sources] and an exit shape adds one more, so 1000 arrives here as 1000,
// 1001, 1010 or 1011. All four have to land in the same bucket, or a shape and
// its exit variant get different sample counts and stop comparing.
func repsFor(nodes int) int {
	switch {
	case nodes <= 21:
		return 500
	case nodes <= 111:
		return 100
	case nodes <= 1011:
		return 15
	default:
		return 1
	}
}

type result struct {
	min             time.Duration
	allocated, peak uint64
	// peakEqualsTotal is set when the heap grew by exactly what the call
	// allocated, so nothing it allocated was freed while it ran. Everything was
	// still live at the end, and the two columns are one measurement rather
	// than two independent ones.
	peakEqualsTotal bool
}

// measure times the requested number of calls, then takes allocation and peak
// heap from one more. The timings and the memory figures come from different
// invocations on purpose: runtime.ReadMemStats stops the world, so sampling
// inside the timed runs visibly inflated the largest rows when the two were
// merged.
func measure(reps int, f func() any) result {
	times := make([]time.Duration, 0, reps)

	for range reps {
		runtime.GC()

		start := time.Now()
		res := f()
		elapsed := time.Since(start)

		runtime.KeepAlive(res)

		times = append(times, elapsed)
	}

	slices.Sort(times)

	allocated, peak := sampleMemory(f)

	return result{
		min:             times[0],
		allocated:       allocated,
		peak:            peak,
		peakEqualsTotal: peak == allocated,
	}
}

// sampleMemory returns bytes allocated by one call to f and the high-water mark
// of the heap during it, both above the baseline immediately before.
//
// The collector stays on, so peak is closer than a total to what decides
// whether a server survives. Three caveats. It counts garbage not yet
// collected, so an implementation that allocates and discards heavily has a
// peak that depends on when the collector last ran. The samples are coarse:
// a final reading after the call is folded in, which catches the new build,
// whose heap climbs and stays, while the old scan peaks partway through, so a
// missed sample understates it. And reading the heap pauses the program, which
// slows the call being watched and lets the collector keep up better than it
// otherwise would, understating the peak by more for whichever side allocates
// faster.
func sampleMemory(f func() any) (uint64, uint64) {
	runtime.GC()

	var base runtime.MemStats

	runtime.ReadMemStats(&base)

	high := base.HeapAlloc
	stop, done := make(chan struct{}), make(chan struct{})

	go func() {
		defer close(done)

		var ms runtime.MemStats

		ticker := time.NewTicker(samplePeriod)
		defer ticker.Stop()

		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}

			runtime.ReadMemStats(&ms)

			if ms.HeapAlloc > high {
				high = ms.HeapAlloc
			}
		}
	}()

	res := f()

	close(stop)
	<-done

	var end runtime.MemStats

	runtime.ReadMemStats(&end)

	if end.HeapAlloc > high {
		high = end.HeapAlloc
	}

	runtime.KeepAlive(res)

	return end.TotalAlloc - base.TotalAlloc, high - base.HeapAlloc
}

// comparePeerMaps returns "" when both describe identical peer relationships,
// or one of the differences. Peer order is not compared: the two order them
// differently by construction and nothing downstream depends on it.
func comparePeerMaps(want, got map[types.NodeID][]types.NodeView) string {
	if len(want) != len(got) {
		return fmt.Sprintf("old implementation lists %d nodes with peers, new one lists %d",
			len(want), len(got))
	}

	for id, wantPeers := range want {
		gotPeers, ok := got[id]
		if !ok {
			return fmt.Sprintf("node %d has peers in the old implementation but not the new one", id)
		}

		if !slices.Equal(sortedIDs(wantPeers), sortedIDs(gotPeers)) {
			return fmt.Sprintf("node %d: old implementation peers %v, new one %v",
				id, sortedIDs(wantPeers), sortedIDs(gotPeers))
		}
	}

	return ""
}

func sortedIDs(peers []types.NodeView) []types.NodeID {
	out := make([]types.NodeID, 0, len(peers))
	for _, p := range peers {
		out = append(out, p.ID())
	}

	slices.Sort(out)

	return out
}

func countEntries(m map[types.NodeID][]types.NodeView) int {
	total := 0
	for _, peers := range m {
		total += len(peers)
	}

	return total
}

// buildFleet puts the sources first so tagging is an index comparison. Nodes
// are dual-stack because real fleets are: the old scan calls IPs() per pair
// and the new one once per node, so single-stack would understate the gap.
//
// A minority advertise approved subnet routes and a few are exit nodes. Only
// the shapes with exit set name an exit node in their policy; for the rest the
// peer map is unchanged, but on the sparse rows the prefix-overlap and
// internet-destination tests are reached rather than short-circuited. On the
// dense rows DestsContainsIP and SrcsContainsIPs answer first, leaving
// SrcsOverlapsPrefixes as the only route predicate still reached — and only on
// the old side, because canAccess assigns that term unconditionally. The dense
// figures stay a pure-IP measurement.
//
// A shape with exit set gets one further node in its own tag:exit tier, last so
// the tiers stay index comparisons. One, not a proportion: a real tailnet runs
// a handful of exit nodes whatever its size. The sprinkled ones below are not
// that node — they also carry tag:target, so a policy reaches them by address
// like any other target, and their exit routes exist to make the exit-node
// test fire rather than to be named by a grant.
func buildFleet(sh shape, nodes int) []types.NodeView {
	extra := 0
	if sh.sparse {
		extra = sources
	}

	dedicatedExit := 0
	if sh.exit {
		dedicatedExit = 1
	}

	exitRoutes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}

	out := make([]types.NodeView, 0, nodes+extra+dedicatedExit)

	for i := range nodes + extra + dedicatedExit {
		id := uint64(i + 1)

		v4 := netip.AddrFrom4([4]byte{100, 64, byte(id >> 8), byte(id & 0xff)})
		v6 := netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0::%x", id))

		hostinfo := &tailcfg.Hostinfo{}

		tag := "tag:target"

		var approved []netip.Prefix

		switch {
		case i < extra:
			tag = "tag:source"
		case i >= nodes+extra:
			tag = "tag:exit"
			approved = exitRoutes
		case i%101 == 0:
			approved = exitRoutes
		case i%20 == 0:
			approved = []netip.Prefix{
				netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", id>>8&0xff, id&0xff)),
			}
		}

		hostinfo.RoutableIPs = approved

		n := &types.Node{
			ID:             types.NodeID(id),
			IPv4:           &v4,
			IPv6:           &v6,
			Hostname:       fmt.Sprintf("n%d", id),
			GivenName:      fmt.Sprintf("n%d", id),
			RegisterMethod: "authkey",
			Hostinfo:       hostinfo,
			ApprovedRoutes: approved,
			Tags:           types.Strings{tag},
		}

		out = append(out, n.View())
	}

	return out
}

// worseThanParity reports whether the new side lost by enough to be worth
// marking. The band covers run-to-run drift: the two memory columns come from
// a single call each, where the time columns are the best of many, and on the
// smallest fleets they move enough between runs to mark and unmark a row.
// A marker that changes its mind run to run is one nobody reads.
func worseThanParity[T ~int64 | ~uint64](oldVal, newVal T) bool {
	const band = 0.90

	return float64(oldVal) < float64(newVal)*band
}

// ratio reports old divided by new, so every ratio column points the same way:
// above 1.00 the new implementation is better on that measure, below 1.00 it is
// worse. Adjacent columns pointing opposite ways would be easy to misread.
func ratio[T ~int64 | ~uint64](oldVal, newVal T) string {
	if newVal == 0 {
		return "n/a"
	}

	return fmt.Sprintf("%.2fx", float64(oldVal)/float64(newVal))
}

// peakStr marks a peak equal to the call's total allocation, so the pair is not
// read as two independent measurements.
func peakStr(r result) string {
	if r.peakEqualsTotal {
		return mib(r.peak) + "*"
	}

	return mib(r.peak)
}

func dur(d time.Duration) string {
	switch {
	case d >= time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d >= time.Millisecond:
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	case d >= time.Microsecond:
		return fmt.Sprintf("%.1fus", float64(d)/float64(time.Microsecond))
	default:
		return fmt.Sprintf("%dns", d.Nanoseconds())
	}
}

func mib(b uint64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
