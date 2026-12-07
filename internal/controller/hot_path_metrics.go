package controller

import (
	"expvar"
	"time"
)

// Hot-path observation counters. Labels stay coarse (stage name only) so cardinality
// cannot grow with user/report IDs. Exposed on the loopback pprof/expvar listener.
var (
	hotPathRequests   = expvar.NewMap("oboard_hot_path_requests")
	hotPathErrors     = expvar.NewMap("oboard_hot_path_errors")
	hotPathStageNanos = expvar.NewMap("oboard_hot_path_stage_ns")
)

type hotPathSpan struct {
	name  string
	start time.Time
}

func startHotPath(name string) hotPathSpan {
	hotPathRequests.Add(name, 1)
	return hotPathSpan{name: name, start: time.Now()}
}

func (s hotPathSpan) stage(stage string, started time.Time) {
	hotPathStageNanos.Add(stage, time.Since(started).Nanoseconds())
}

func (s hotPathSpan) end(err error) {
	hotPathStageNanos.Add(s.name+"_total", time.Since(s.start).Nanoseconds())
	if err != nil {
		hotPathErrors.Add(s.name, 1)
	}
}
