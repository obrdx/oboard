// Package globalprobe holds the pure route search used by one-shot global
// probes. It works on measured, directed edges between opaque node keys and
// never talks to Agents or storage.
package globalprobe

import (
	"math"
	"sort"
	"sync"
)

// Edge is one measured direction: avg RTT of the replies and packet loss.
type Edge struct {
	AvgMS       float64 `json:"avg_ms"`
	LossPercent float64 `json:"loss_percent"`
	// Method is icmp or tcp; Port is the TCP port that answered.
	Method string `json:"method,omitempty"`
	Port   int    `json:"port,omitempty"`
}

// Weight is the cost used to rank routes. Loss inflates the RTT; a fully lost
// edge is unusable.
func (e Edge) Weight() (float64, bool) {
	if e.LossPercent >= 100 || e.AvgMS <= 0 || math.IsNaN(e.AvgMS) {
		return 0, false
	}
	return e.AvgMS * (1 + 2*e.LossPercent/100), true
}

// Graph is a set of directed measured edges, safe for concurrent writers.
type Graph struct {
	mu    sync.RWMutex
	edges map[[2]string]Edge
}

func NewGraph() *Graph { return &Graph{edges: map[[2]string]Edge{}} }

func (g *Graph) Set(from, to string, edge Edge) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.edges[[2]string{from, to}] = edge
}

func (g *Graph) Get(from, to string) (Edge, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	edge, ok := g.edges[[2]string{from, to}]
	return edge, ok
}

func (g *Graph) weight(from, to string) (float64, bool) {
	edge, ok := g.Get(from, to)
	if !ok {
		return 0, false
	}
	return edge.Weight()
}

// Route is one simple path from source to destination.
type Route struct {
	Nodes   []string `json:"nodes"`
	Score   float64  `json:"score"`
	TotalMS float64  `json:"total_ms"`
	Relays  int      `json:"relays"`
}

// TopCandidates ranks relays by the best one-relay cost source->r->dest and
// returns at most k of them that are reachable on both edges.
func TopCandidates(g *Graph, source, dest string, relays []string, k int) []string {
	type scored struct {
		key   string
		score float64
	}
	items := []scored{}
	for _, relay := range relays {
		a, ok1 := g.weight(source, relay)
		b, ok2 := g.weight(relay, dest)
		if ok1 && ok2 {
			items = append(items, scored{relay, a + b})
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score < items[j].score
		}
		return items[i].key < items[j].key
	})
	out := []string{}
	for _, item := range items {
		if len(out) >= k {
			break
		}
		out = append(out, item.key)
	}
	return out
}

// BestRoutes returns up to limit simple routes from source to dest through at
// most maxRelays relays, ordered by score. Each relay adds penaltyMS to the
// score so a route only takes an extra hop when it is really faster. The
// direct edge is a candidate like any other route.
func BestRoutes(g *Graph, source, dest string, relays []string, maxRelays int, penaltyMS float64, limit int) []Route {
	if limit <= 0 {
		return nil
	}
	var best []Route
	bound := func() float64 {
		if len(best) < limit {
			return math.Inf(1)
		}
		return best[len(best)-1].Score
	}
	insert := func(route Route) {
		best = append(best, route)
		sort.SliceStable(best, func(i, j int) bool {
			if best[i].Score != best[j].Score {
				return best[i].Score < best[j].Score
			}
			if best[i].Relays != best[j].Relays {
				return best[i].Relays < best[j].Relays
			}
			return joinKey(best[i].Nodes) < joinKey(best[j].Nodes)
		})
		if len(best) > limit {
			best = best[:limit]
		}
	}
	visited := map[string]bool{source: true}
	path := []string{source}
	var walk func(node string, score, total float64)
	walk = func(node string, score, total float64) {
		if score >= bound() {
			return
		}
		if w, ok := g.weight(node, dest); ok {
			edge, _ := g.Get(node, dest)
			finalScore := score + w
			if finalScore < bound() {
				nodes := append(append([]string(nil), path...), dest)
				insert(Route{Nodes: nodes, Score: round3(finalScore), TotalMS: round3(total + edge.AvgMS), Relays: len(nodes) - 2})
			}
		}
		if len(path)-1 >= maxRelays {
			return
		}
		for _, relay := range relays {
			if visited[relay] || relay == dest {
				continue
			}
			w, ok := g.weight(node, relay)
			if !ok {
				continue
			}
			edge, _ := g.Get(node, relay)
			visited[relay] = true
			path = append(path, relay)
			walk(relay, score+w+penaltyMS, total+edge.AvgMS)
			path = path[:len(path)-1]
			visited[relay] = false
		}
	}
	walk(source, 0, 0)
	return best
}

func joinKey(nodes []string) string {
	out := ""
	for _, node := range nodes {
		out += node + "\x00"
	}
	return out
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

// Delete removes one measured direction.
func (g *Graph) Delete(from, to string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.edges, [2]string{from, to})
}

// DeleteFrom removes every edge measured by one node.
func (g *Graph) DeleteFrom(from string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key := range g.edges {
		if key[0] == from {
			delete(g.edges, key)
		}
	}
}

// Asymmetry is the cross-check of one node's own measurements against what
// other nodes measured towards it.
type Asymmetry struct {
	Pairs   int      `json:"pairs"`
	Suspect []string `json:"suspect_peers"`
}

// Untrusted reports whether most of this node's comparable measurements were
// impossibly fast, so none of its measurements can be relied on.
func (a Asymmetry) Untrusted() bool { return len(a.Suspect) > 0 && len(a.Suspect)*2 >= a.Pairs }

// CheckSymmetry compares both directions between every pair of nodes that
// measured each other. Paths are close to symmetric in RTT; when one side is
// far below the other the faster side did not reach the real host (a local or
// upstream transparent proxy answered instead). Each such fast edge is
// removed, and the per-node outcome is returned so a caller can drop a node
// whose measurements are mostly fake. minMS ignores pairs too fast to judge;
// ratio is the largest fast/slow quotient still treated as plausible.
func CheckSymmetry(g *Graph, nodes []string, minMS, ratio float64) map[string]Asymmetry {
	out := map[string]Asymmetry{}
	for i, a := range nodes {
		for _, b := range nodes[i+1:] {
			ab, ok1 := g.Get(a, b)
			ba, ok2 := g.Get(b, a)
			if !ok1 || !ok2 || ab.LossPercent >= 100 || ba.LossPercent >= 100 {
				continue
			}
			ra, rb := out[a], out[b]
			ra.Pairs++
			rb.Pairs++
			low, high, lowNode, highNode := ab.AvgMS, ba.AvgMS, a, b
			if ba.AvgMS < ab.AvgMS {
				low, high, lowNode, highNode = ba.AvgMS, ab.AvgMS, b, a
			}
			if high >= minMS && low < high*ratio {
				g.Delete(lowNode, highNode)
				if lowNode == a {
					ra.Suspect = append(ra.Suspect, b)
				} else {
					rb.Suspect = append(rb.Suspect, a)
				}
			}
			out[a], out[b] = ra, rb
		}
	}
	return out
}
