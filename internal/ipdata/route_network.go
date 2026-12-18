package ipdata

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

type routeNetworkSpec struct {
	code     string
	label    string
	category string
}

const (
	routeCatChinaPremium  = "china_premium"
	routeCatChinaMixed    = "china_mixed"
	routeCatChinaBackbone = "china_backbone"
	routeCatTransit       = "transit"
	routeCatIX            = "ix"
)

type routePrefixRule struct {
	prefix netip.Prefix
	spec   routeNetworkSpec
}

var routeBackbonePrefixes = []routePrefixRule{
	{prefix: netip.MustParsePrefix("59.43.0.0/16"), spec: routeNetworkSpec{code: "cn2", label: "CN2", category: routeCatChinaPremium}},
	{prefix: netip.MustParsePrefix("202.97.0.0/16"), spec: routeNetworkSpec{code: "ct_163", label: "163", category: routeCatChinaBackbone}},
	{prefix: netip.MustParsePrefix("218.105.0.0/16"), spec: routeNetworkSpec{code: "cu_9929", label: "9929", category: routeCatChinaPremium}},
	{prefix: netip.MustParsePrefix("210.51.0.0/16"), spec: routeNetworkSpec{code: "cu_9929", label: "9929", category: routeCatChinaPremium}},
	{prefix: netip.MustParsePrefix("219.158.0.0/16"), spec: routeNetworkSpec{code: "cu_4837", label: "4837", category: routeCatChinaBackbone}},
}

var telecomIPv6CorePrefix = netip.MustParsePrefix("240e:0:a::/48")

var routeNetworkByASN = map[string]routeNetworkSpec{
	// China premium & international gateways
	"AS4809":  {code: "cn2", label: "CN2", category: routeCatChinaPremium},
	"AS23764": {code: "ctg", label: "CTG", category: routeCatChinaPremium},
	"AS9929":  {code: "cu_9929", label: "9929", category: routeCatChinaPremium},
	"AS10099": {code: "cug", label: "CUG", category: routeCatChinaPremium},
	"AS58807": {code: "cmin2", label: "CMIN2", category: routeCatChinaPremium},
	"AS58453": {code: "cmi", label: "CMI", category: routeCatChinaPremium},

	// China standard backbones
	"AS4134":   {code: "ct_163_as", label: "163", category: routeCatChinaBackbone},
	"AS4837":   {code: "cu_4837_as", label: "4837", category: routeCatChinaBackbone},
	"AS9808":   {code: "cmnet", label: "CMNET", category: routeCatChinaBackbone},
	"AS4538":   {code: "cernet", label: "CERNET", category: routeCatChinaBackbone},
	"AS23910":  {code: "cernet2", label: "CERNET2", category: routeCatChinaBackbone},
	"AS7497":   {code: "cstnet", label: "CSTNET", category: routeCatChinaBackbone},
	"AS7641":   {code: "cbn", label: "CBN", category: routeCatChinaBackbone},
	"AS146788": {code: "cbn", label: "CBN", category: routeCatChinaBackbone},

	// Global Tier-1 & major international transit
	"AS137409": {code: "gsl", label: "GSL", category: routeCatTransit},
	"AS9002":   {code: "retn", label: "RETN", category: routeCatTransit},
	"AS983":    {code: "akari", label: "Akari", category: routeCatTransit},
	"AS38136":  {code: "akari", label: "Akari", category: routeCatTransit},
	"AS2914":   {code: "ntt", label: "NTT", category: routeCatTransit},
	"AS1299":   {code: "arelion", label: "Arelion", category: routeCatTransit},
	"AS3356":   {code: "lumen", label: "Lumen", category: routeCatTransit},
	"AS3549":   {code: "lumen", label: "Lumen", category: routeCatTransit},
	"AS174":    {code: "cogent", label: "Cogent", category: routeCatTransit},
	"AS3257":   {code: "gtt", label: "GTT", category: routeCatTransit},
	"AS3491":   {code: "pccw", label: "PCCW", category: routeCatTransit},
	"AS6939":   {code: "he", label: "HE", category: routeCatTransit},
	"AS6453":   {code: "tata", label: "Tata", category: routeCatTransit},
	"AS6461":   {code: "zayo", label: "Zayo", category: routeCatTransit},
	"AS4637":   {code: "telstra", label: "Telstra", category: routeCatTransit},
	"AS6762":   {code: "sparkle", label: "Sparkle", category: routeCatTransit},
	"AS3320":   {code: "dtag", label: "DTAG", category: routeCatTransit},
	"AS5511":   {code: "orange", label: "Orange", category: routeCatTransit},
	"AS1273":   {code: "vodafone", label: "Vodafone", category: routeCatTransit},
	"AS8220":   {code: "colt", label: "Colt", category: routeCatTransit},
	"AS12956":  {code: "telxius", label: "Telxius", category: routeCatTransit},
	"AS7018":   {code: "att", label: "AT&T", category: routeCatTransit},
	"AS701":    {code: "verizon", label: "Verizon", category: routeCatTransit},
	"AS2828":   {code: "verizon", label: "Verizon", category: routeCatTransit},
	"AS7922":   {code: "comcast", label: "Comcast", category: routeCatTransit},
	"AS6830":   {code: "liberty_global", label: "Liberty Global", category: routeCatTransit},

	// Major APAC carriers
	"AS2497":  {code: "iij", label: "IIJ", category: routeCatTransit},
	"AS17676": {code: "softbank", label: "SoftBank", category: routeCatTransit},
	"AS4725":  {code: "softbank", label: "SoftBank", category: routeCatTransit},
	"AS2516":  {code: "kddi", label: "KDDI", category: routeCatTransit},
	"AS4766":  {code: "kt", label: "KT", category: routeCatTransit},
	"AS9318":  {code: "skb", label: "SKB", category: routeCatTransit},
	"AS3786":  {code: "lgu", label: "LG U+", category: routeCatTransit},
	"AS3462":  {code: "hinet", label: "HiNet", category: routeCatTransit},
	"AS4760":  {code: "hkt", label: "HKT", category: routeCatTransit},
	"AS9304":  {code: "hgc", label: "HGC", category: routeCatTransit},
	"AS9269":  {code: "hkbn", label: "HKBN", category: routeCatTransit},
	"AS7473":  {code: "singtel", label: "Singtel", category: routeCatTransit},
	"AS7474":  {code: "singtel", label: "Singtel", category: routeCatTransit},

	// Common edge / hosting / cloud backbones
	"AS21859":  {code: "zenlayer", label: "Zenlayer", category: routeCatTransit},
	"AS60068":  {code: "cdn77", label: "CDN77", category: routeCatTransit},
	"AS906":    {code: "dmit", label: "DMIT", category: routeCatTransit},
	"AS3214":   {code: "xtom", label: "xTom", category: routeCatTransit},
	"AS57695":  {code: "misaka", label: "Misaka", category: routeCatTransit},
	"AS3223":   {code: "voxility", label: "Voxility", category: routeCatTransit},
	"AS13335":  {code: "cloudflare", label: "Cloudflare", category: routeCatTransit},
	"AS45102":  {code: "alibaba", label: "Alibaba", category: routeCatTransit},
	"AS37963":  {code: "alibaba", label: "Alibaba", category: routeCatTransit},
	"AS132203": {code: "tencent", label: "Tencent", category: routeCatTransit},
	"AS45090":  {code: "tencent", label: "Tencent", category: routeCatTransit},
	"AS136907": {code: "huawei", label: "Huawei", category: routeCatTransit},
	"AS15169":  {code: "google", label: "Google", category: routeCatTransit},
	"AS16509":  {code: "aws", label: "AWS", category: routeCatTransit},
	"AS8075":   {code: "microsoft", label: "Microsoft", category: routeCatTransit},
	"AS31898":  {code: "oracle", label: "Oracle", category: routeCatTransit},
	"AS24940":  {code: "hetzner", label: "Hetzner", category: routeCatTransit},
	"AS16276":  {code: "ovh", label: "OVH", category: routeCatTransit},

	// Internet exchanges
	"AS4635": {code: "hkix", label: "HKIX", category: routeCatIX},
	"AS6695": {code: "decix", label: "DE-CIX", category: routeCatIX},
	"AS1200": {code: "amsix", label: "AMS-IX", category: routeCatIX},
	"AS5459": {code: "linx", label: "LINX", category: routeCatIX},
}

type routeTokenRule struct {
	tokens []string
	spec   routeNetworkSpec
}

var routeFallbackTokenRules = []routeTokenRule{
	{tokens: []string{"cmin2"}, spec: routeNetworkSpec{code: "cmin2", label: "CMIN2", category: routeCatChinaPremium}},
	{tokens: []string{"ctgnet"}, spec: routeNetworkSpec{code: "ctg", label: "CTG", category: routeCatChinaPremium}},
	{tokens: []string{"hkix"}, spec: routeNetworkSpec{code: "hkix", label: "HKIX", category: routeCatIX}},
	{tokens: []string{"de-cix", "decix"}, spec: routeNetworkSpec{code: "decix", label: "DE-CIX", category: routeCatIX}},
	{tokens: []string{"ams-ix", "amsix"}, spec: routeNetworkSpec{code: "amsix", label: "AMS-IX", category: routeCatIX}},
	{tokens: []string{"linx"}, spec: routeNetworkSpec{code: "linx", label: "LINX", category: routeCatIX}},
	{tokens: []string{"bbix"}, spec: routeNetworkSpec{code: "bbix", label: "BBIX", category: routeCatIX}},
	{tokens: []string{"jpix"}, spec: routeNetworkSpec{code: "jpix", label: "JPIX", category: routeCatIX}},
	{tokens: []string{"sgix"}, spec: routeNetworkSpec{code: "sgix", label: "SGIX", category: routeCatIX}},
	{tokens: []string{"akari"}, spec: routeNetworkSpec{code: "akari", label: "Akari", category: routeCatTransit}},
	{tokens: []string{"retn"}, spec: routeNetworkSpec{code: "retn", label: "RETN", category: routeCatTransit}},
	{tokens: []string{"globalsecurelayer"}, spec: routeNetworkSpec{code: "gsl", label: "GSL", category: routeCatTransit}},
}

func normalizeTraceASN(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "AS") {
		s = "AS" + s
	}
	if !asnPattern.MatchString(s) {
		return ""
	}
	return s
}

func canonicalTraceIP(raw string) (netip.Addr, string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, "", false
	}
	addr = addr.Unmap()
	return addr, addr.String(), true
}

func matchHopGeography(hop model.NetworkTraceHop, canonicalAddr string) (model.NetworkTraceGeography, bool) {
	var fallback model.NetworkTraceGeography
	found := false
	for _, geo := range hop.Geography {
		_, geoIP, ok := canonicalTraceIP(geo.Address)
		if !ok || geoIP != canonicalAddr {
			continue
		}
		if geo.ASN != "" {
			return geo, true
		}
		if !found {
			fallback = geo
			found = true
		}
	}
	return fallback, found
}

func collectGeoText(geo model.NetworkTraceGeography) string {
	parts := []string{geo.Owner, geo.ISP}
	for key, values := range geo.Router {
		parts = append(parts, key)
		parts = append(parts, values...)
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func textHasToken(text, token string) bool {
	if text == "" || token == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(text[start:], token)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(token)
		leftOK := pos == 0 || !isASCIITokenChar(text[pos-1])
		rightOK := end == len(text) || !isASCIITokenChar(text[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isASCIITokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func classifyTraceAddress(addr netip.Addr, geo model.NetworkTraceGeography) (routeNetworkSpec, string, bool) {
	asn := normalizeTraceASN(geo.ASN)
	for _, rule := range routeBackbonePrefixes {
		if rule.prefix.Contains(addr) {
			return rule.spec, asn, true
		}
	}
	if telecomIPv6CorePrefix.Contains(addr) && (asn == "" || asn == "AS4134") {
		return routeNetworkSpec{code: "ct_163", label: "163", category: routeCatChinaBackbone}, asn, true
	}
	if asn != "" {
		if spec, ok := routeNetworkByASN[asn]; ok {
			return spec, asn, true
		}
	}
	text := collectGeoText(geo)
	if text != "" {
		for _, rule := range routeFallbackTokenRules {
			for _, token := range rule.tokens {
				if textHasToken(text, token) {
					return rule.spec, asn, true
				}
			}
		}
		if textHasToken(text, "gsl") && textHasToken(text, "networks") {
			return routeNetworkSpec{code: "gsl", label: "GSL", category: routeCatTransit}, asn, true
		}
		if textHasToken(text, "equinix") && (textHasToken(text, "ix") || textHasToken(text, "exchange")) {
			return routeNetworkSpec{code: "equinix_ix", label: "Equinix IX", category: routeCatIX}, asn, true
		}
	}
	return routeNetworkSpec{}, asn, false
}

// AnalyzeTrace derives structured carrier, backbone, and transit network labels
// directly from an existing trace result without external lookups.
func AnalyzeTrace(trace model.NetworkTraceResult) model.RouteAnalysis {
	_, asnErr := TraceASNPath(trace)
	complete := asnErr == nil

	type hopCandidate struct {
		hop     int
		address string
		asn     string
		spec    routeNetworkSpec
		isIPv4  bool
	}
	candidates := make([]hopCandidate, 0, len(trace.Hops))
	hasCN2 := false
	hasCN2IPv4 := false
	hasCTG := false
	has163Backbone := false
	has9929 := false
	has4837Backbone := false
	hasCMIN2 := false
	hasCMI := false

	for _, hop := range trace.Hops {
		seenAddr := map[string]bool{}
		for _, raw := range hop.Addresses {
			addr, canonical, ok := canonicalTraceIP(raw)
			if !ok || !PublicIP(canonical) || seenAddr[canonical] {
				continue
			}
			seenAddr[canonical] = true
			geo, _ := matchHopGeography(hop, canonical)
			spec, asn, matched := classifyTraceAddress(addr, geo)
			if !matched {
				continue
			}
			switch spec.code {
			case "cn2":
				hasCN2 = true
				if addr.Is4() {
					hasCN2IPv4 = true
				}
			case "ctg":
				hasCTG = true
			case "ct_163":
				has163Backbone = true
			case "cu_9929":
				has9929 = true
			case "cu_4837":
				has4837Backbone = true
			case "cmin2":
				hasCMIN2 = true
			case "cmi":
				hasCMI = true
			}
			candidates = append(candidates, hopCandidate{
				hop:     hop.Hop,
				address: canonical,
				asn:     asn,
				spec:    spec,
				isIPv4:  addr.Is4(),
			})
		}
	}

	cn2Spec := routeNetworkSpec{code: "cn2", label: "CN2", category: routeCatChinaPremium}
	if hasCN2 {
		if has163Backbone {
			cn2Spec = routeNetworkSpec{code: "cn2_gt", label: "CN2 GT", category: routeCatChinaMixed}
		} else if complete && hasCN2IPv4 {
			cn2Spec = routeNetworkSpec{code: "cn2_gia", label: "CN2 GIA", category: routeCatChinaPremium}
		}
	}

	analysis := model.RouteAnalysis{
		Networks: []string{},
		Complete: complete,
	}
	seenTransit := map[string]bool{}
	lineParts := []string{}
	seenLine := map[string]bool{}

	for _, item := range candidates {
		spec := item.spec
		if spec.code == "ct_163_as" && (hasCN2 || hasCTG) && !has163Backbone {
			continue
		}
		if spec.code == "cu_4837_as" && has9929 && !has4837Backbone {
			continue
		}
		if spec.code == "cn2" {
			spec = cn2Spec
		}
		analysis.Hops = append(analysis.Hops, model.RouteNetworkHop{
			Hop:      item.hop,
			Address:  item.address,
			ASN:      item.asn,
			Code:     spec.code,
			Label:    spec.label,
			Category: spec.category,
		})
		if len(analysis.Networks) == 0 || analysis.Networks[len(analysis.Networks)-1] != spec.label {
			analysis.Networks = append(analysis.Networks, spec.label)
		}
		switch spec.category {
		case routeCatTransit, routeCatIX:
			if !seenTransit[spec.label] {
				seenTransit[spec.label] = true
				analysis.Transits = append(analysis.Transits, spec.label)
			}
		case routeCatChinaPremium, routeCatChinaMixed, routeCatChinaBackbone:
			if spec.code == "cmnet" && (hasCMIN2 || hasCMI) {
				continue
			}
			if (spec.code == "ct_163" || spec.code == "ct_163_as") && cn2Spec.code == "cn2_gt" {
				continue
			}
			if !seenLine[spec.label] {
				seenLine[spec.label] = true
				lineParts = append(lineParts, spec.label)
			}
		}
	}

	if len(lineParts) > 0 {
		analysis.Line = strings.Join(lineParts, " → ")
	}
	if len(analysis.Networks) > 0 {
		analysis.Summary = strings.Join(analysis.Networks, " → ")
	}
	return analysis
}

// RouteChanged reports whether two complete route versions represent a
// different path, comparing both ASN sequence and derived network/line
// classification so backbone shifts inside the same ASN sequence (such as
// CN2 GIA degrading to CN2 GT) are detected as path changes.
func RouteChanged(prevASN []string, prevTrace model.NetworkTraceResult, nextASN []string, nextTrace model.NetworkTraceResult) bool {
	if !slices.Equal(prevASN, nextASN) {
		return true
	}
	prev := AnalyzeTrace(prevTrace)
	next := AnalyzeTrace(nextTrace)
	return prev.Line != next.Line || !slices.Equal(prev.Networks, next.Networks)
}
