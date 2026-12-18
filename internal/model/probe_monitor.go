package model

import "encoding/json"

type ProbeMonitor struct {
	ID              int64           `json:"id"`
	ServerID        int64           `json:"server_id"`
	Name            string          `json:"name"`
	Kind            string          `json:"kind"`
	Target          string          `json:"target"`
	Mode            string          `json:"mode"`
	Port            int             `json:"port"`
	IntervalSeconds int             `json:"interval_seconds"`
	Enabled         bool            `json:"enabled"`
	Revision        int64           `json:"revision"`
	CheckedAt       string          `json:"checked_at"`
	Status          string          `json:"status"`
	Error           string          `json:"error"`
	Result          json.RawMessage `json:"result"`
}

type RouteNetworkHop struct {
	Hop      int    `json:"hop"`
	Address  string `json:"address"`
	ASN      string `json:"asn,omitempty"`
	Code     string `json:"code"`
	Label    string `json:"label"`
	Category string `json:"category"`
}

type RouteAnalysis struct {
	Summary  string            `json:"summary,omitempty"`
	Line     string            `json:"line,omitempty"`
	Networks []string          `json:"networks"`
	Transits []string          `json:"transits,omitempty"`
	Complete bool              `json:"complete"`
	Hops     []RouteNetworkHop `json:"hops,omitempty"`
}

type ProbeRouteVersion struct {
	ID         int64              `json:"id"`
	CheckedAt  string             `json:"checked_at"`
	LastSeenAt string             `json:"last_seen_at"`
	ASNPath    []string           `json:"asn_path"`
	Route      *RouteAnalysis     `json:"route,omitempty"`
	Trace      NetworkTraceResult `json:"trace"`
}
