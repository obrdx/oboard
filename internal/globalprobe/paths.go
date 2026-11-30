// Package globalprobe holds the pure route search used by one-shot global
// probes. It works on measured, directed edges between opaque node keys and
// never talks to Agents or storage.
package globalprobe

import (
	"math"
	"sort"
)

// Edge is one measured direction: avg RTT of the replies and packet loss.
type Edge struct {
	AvgMS       float64 `json:"avg_ms"`
	LossPercent float64 `json:"loss_percent"`
}

// Weight is the cost used to rank routes. Loss inflates the RTT; a fully lost
// edge is unusable.
func (e Edge) Weight() (float64, bool) {
	if e.LossPercent >= 100 || e.AvgMS <= 0 || math.IsNaN(e.AvgMS) {
		return 0, false
	}
	return e.AvgMS * (1 + 2*e.LossPercent/100), true
}

// Graph is a set of directed measured edges.
type Graph struct {
	edges map[[2]string]Edge
}

func NewGraph() *Graph { return &Graph{edges: map[[2]string]Edge{}} }

func (g *Graph) Set(from, to string, edge Edge) { g.edges[[2]string{from, to}] = edge }

func (g *Graph) Get(from, to string) (Edge, bool) {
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
