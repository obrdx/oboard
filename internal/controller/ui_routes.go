package controller

import "strings"

// knownUIPagePaths is the exact set of panel routes that may fall back to
// index.html. Unknown paths must 404 instead of serving the login SPA.
// Keep in sync with web/src/main.tsx pathTabs.
var knownUIPagePaths = map[string]struct{}{
	"/":                     {},
	"/account":              {},
	"/audit":                {},
	"/automation":           {},
	"/billing":              {},
	"/dashboard":            {},
	"/dns":                  {},
	"/dns-records":          {},
	"/external-outbounds":   {},
	"/inbounds":             {},
	"/mtu":                  {},
	"/node-order-templates": {},
	"/nodes":                {},
	"/notifications":        {},
	"/outbounds":            {},
	"/plans":                {},
	"/proxy-paths":          {},
	"/return-latency":       {},
	"/routing":              {},
	"/servers":              {},
	"/plugins":              {},
	"/plugin-runs":          {},
	"/settings":             {},
	"/subscriptions":        {},
	"/tasks":                {},
	"/traffic-forwarding":   {},
	"/users":                {},
	"/vpngate":              {},
}

func isKnownUIPagePath(path string) bool {
	cleaned := strings.TrimRight(path, "/")
	if cleaned == "" {
		cleaned = "/"
	}
	_, ok := knownUIPagePaths[cleaned]
	return ok
}
