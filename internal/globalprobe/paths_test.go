package globalprobe

import (
	"reflect"
	"testing"
)

func TestBestRoutesPrefersFasterRelayAndRanksDirect(t *testing.T) {
	g := NewGraph()
	g.Set("s", "t", Edge{AvgMS: 200})
	g.Set("s", "a", Edge{AvgMS: 30})
	g.Set("a", "t", Edge{AvgMS: 40})
	g.Set("s", "b", Edge{AvgMS: 10})
	g.Set("b", "t", Edge{AvgMS: 300})
	g.Set("b", "a", Edge{AvgMS: 5})
	routes := BestRoutes(g, "s", "t", []string{"a", "b"}, 3, 2, 3)
	if len(routes) != 3 {
		t.Fatalf("routes = %+v", routes)
	}
	if !reflect.DeepEqual(routes[0].Nodes, []string{"s", "b", "a", "t"}) || routes[0].TotalMS != 55 || routes[0].Score != 59 || routes[0].Relays != 2 {
		t.Fatalf("best route = %+v", routes[0])
	}
	if !reflect.DeepEqual(routes[1].Nodes, []string{"s", "a", "t"}) || !reflect.DeepEqual(routes[2].Nodes, []string{"s", "t"}) {
		t.Fatalf("ranking = %+v", routes)
	}
}

func TestBestRoutesHonorsRelayLimitLossAndSimplePaths(t *testing.T) {
	g := NewGraph()
	g.Set("s", "a", Edge{AvgMS: 1})
	g.Set("a", "b", Edge{AvgMS: 1})
	g.Set("b", "a", Edge{AvgMS: 1})
	g.Set("b", "t", Edge{AvgMS: 1})
	g.Set("a", "t", Edge{AvgMS: 50, LossPercent: 100})
	if routes := BestRoutes(g, "s", "t", []string{"a", "b"}, 1, 0, 3); len(routes) != 0 {
		t.Fatalf("one relay cannot reach t without the lost edge: %+v", routes)
	}
	routes := BestRoutes(g, "s", "t", []string{"a", "b"}, 2, 0, 5)
	if len(routes) != 1 || !reflect.DeepEqual(routes[0].Nodes, []string{"s", "a", "b", "t"}) {
		t.Fatalf("routes = %+v", routes)
	}
}

func TestBestRoutesPenaltyKeepsFewerRelaysOnTie(t *testing.T) {
	g := NewGraph()
	g.Set("s", "t", Edge{AvgMS: 20})
	g.Set("s", "a", Edge{AvgMS: 9})
	g.Set("a", "t", Edge{AvgMS: 10})
	routes := BestRoutes(g, "s", "t", []string{"a"}, 3, 2, 1)
	if len(routes) != 1 || len(routes[0].Nodes) != 2 {
		t.Fatalf("penalty must keep the direct route: %+v", routes)
	}
}

func TestWeightPenalizesLoss(t *testing.T) {
	if w, ok := (Edge{AvgMS: 100, LossPercent: 50}).Weight(); !ok || w != 200 {
		t.Fatalf("weight = %v %v", w, ok)
	}
	if got := TopCandidates(func() *Graph {
		g := NewGraph()
		g.Set("s", "a", Edge{AvgMS: 50})
		g.Set("a", "t", Edge{AvgMS: 50})
		g.Set("s", "b", Edge{AvgMS: 10})
		g.Set("b", "t", Edge{AvgMS: 10})
		g.Set("s", "c", Edge{AvgMS: 1})
		return g
	}(), "s", "t", []string{"a", "b", "c"}, 5); !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Fatalf("candidates = %v", got)
	}
}

func TestCheckSymmetryDropsImpossiblyFastSide(t *testing.T) {
	g := NewGraph()
	// s answers everything locally: its own edges are ~0.2 ms while others see 50+ ms.
	g.Set("s", "a", Edge{AvgMS: 0.2})
	g.Set("a", "s", Edge{AvgMS: 52})
	g.Set("s", "b", Edge{AvgMS: 0.3})
	g.Set("b", "s", Edge{AvgMS: 70})
	g.Set("a", "b", Edge{AvgMS: 30})
	g.Set("b", "a", Edge{AvgMS: 34})
	result := CheckSymmetry(g, []string{"s", "a", "b"}, 15, 0.35)
	if !result["s"].Untrusted() || result["a"].Untrusted() || result["b"].Untrusted() {
		t.Fatalf("symmetry = %+v", result)
	}
	if _, ok := g.Get("s", "a"); ok {
		t.Fatal("the impossibly fast edge must be removed")
	}
	if _, ok := g.Get("a", "b"); !ok {
		t.Fatal("a plausible asymmetric pair must be kept")
	}
	g.DeleteFrom("a")
	if _, ok := g.Get("a", "s"); ok {
		t.Fatal("DeleteFrom must remove every edge measured by the node")
	}
}
