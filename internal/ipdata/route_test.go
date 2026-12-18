package ipdata

import (
	"errors"
	"reflect"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestASNPathConservativeComparison(t *testing.T) {
	trace := model.NetworkTraceResult{Reached: true, Hops: []model.NetworkTraceHop{{Hop: 1, Addresses: []string{"10.0.0.1"}}, {Hop: 2, Addresses: []string{"1.1.1.1"}}, {Hop: 3, Addresses: []string{"1.0.0.1"}}, {Hop: 4, Addresses: []string{"8.8.8.8"}}}}
	lookup := func(ip string) (string, error) {
		if ip == "8.8.8.8" {
			return "AS15169", nil
		}
		return "AS13335", nil
	}
	got, err := ASNPath(trace, lookup)
	if err != nil || !reflect.DeepEqual(got, []string{"AS13335", "AS15169"}) {
		t.Fatalf("path=%v err=%v", got, err)
	}
	for _, change := range []func(*model.NetworkTraceResult){func(v *model.NetworkTraceResult) { v.Reached = false }, func(v *model.NetworkTraceResult) { v.Truncated = true }, func(v *model.NetworkTraceResult) { v.Hops[1].Addresses = nil }, func(v *model.NetworkTraceResult) { v.Hops[1].Addresses = []string{"1.1.1.1", "8.8.8.8"} }, func(v *model.NetworkTraceResult) { v.Hops[1].Hop = 3 }} {
		copy := trace
		copy.Hops = append([]model.NetworkTraceHop{}, trace.Hops...)
		change(&copy)
		if _, err := ASNPath(copy, lookup); err == nil {
			t.Fatal("incomplete or ambiguous path accepted")
		}
	}
	if _, err := ASNPath(trace, func(string) (string, error) { return "", errors.New("quota") }); err == nil {
		t.Fatal("failed ASN lookup accepted")
	}
}

func testTraceHop(hop int, ip, asn, owner, isp string) model.NetworkTraceHop {
	h := model.NetworkTraceHop{
		Hop:       hop,
		Addresses: []string{ip},
		Probes:    []model.NetworkTraceProbe{{Address: ip, RTTMS: 12}},
	}
	if asn != "" || owner != "" || isp != "" {
		h.Geography = []model.NetworkTraceGeography{{Address: ip, ASN: asn, Owner: owner, ISP: isp}}
	}
	return h
}

func TestAnalyzeTraceClassifiesBackbonesTransitsAndDetectsLineChanges(t *testing.T) {
	cn2GIA := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			{Hop: 1, Addresses: []string{"10.0.0.1"}, Probes: []model.NetworkTraceProbe{{Address: "10.0.0.1", RTTMS: 1}}},
			testTraceHop(2, "103.1.2.3", "AS983", "akari.hk", "Akari Networks"),
			testTraceHop(3, "202.123.1.1", "AS23764", "ctgnet.com", "China Telecom Global"),
			testTraceHop(4, "59.43.130.1", "AS4809", "chinatelecom.cn", "China Telecom"),
			testTraceHop(5, "59.43.80.2", "AS4809", "chinatelecom.cn", "China Telecom"),
			testTraceHop(6, "219.141.136.10", "AS4134", "chinatelecom.cn", "Beijing Telecom"),
		},
	}
	gia := AnalyzeTrace(cn2GIA)
	if !gia.Complete || gia.Line != "CTG → CN2 GIA" || gia.Summary != "Akari → CTG → CN2 GIA" || !reflect.DeepEqual(gia.Networks, []string{"Akari", "CTG", "CN2 GIA"}) || !reflect.DeepEqual(gia.Transits, []string{"Akari"}) {
		t.Fatalf("CN2 GIA analysis = %+v", gia)
	}

	// Same ASN sequence [AS983, AS23764, AS4809, AS4134], but 202.97.* backbone appears: CN2 GIA degrades to CN2 GT.
	cn2GT := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			{Hop: 1, Addresses: []string{"10.0.0.1"}, Probes: []model.NetworkTraceProbe{{Address: "10.0.0.1", RTTMS: 1}}},
			testTraceHop(2, "103.1.2.3", "AS983", "akari.hk", "Akari Networks"),
			testTraceHop(3, "202.123.1.1", "AS23764", "ctgnet.com", "China Telecom Global"),
			testTraceHop(4, "59.43.130.1", "AS4809", "chinatelecom.cn", "China Telecom"),
			testTraceHop(5, "202.97.33.1", "AS4134", "chinatelecom.cn", "China Telecom"),
			testTraceHop(6, "219.141.136.10", "AS4134", "chinatelecom.cn", "Beijing Telecom"),
		},
	}
	gt := AnalyzeTrace(cn2GT)
	if !gt.Complete || gt.Line != "CTG → CN2 GT" || !reflect.DeepEqual(gt.Networks, []string{"Akari", "CTG", "CN2 GT", "163"}) {
		t.Fatalf("CN2 GT analysis = %+v", gt)
	}
	asnGIA, err := TraceASNPath(cn2GIA)
	if err != nil {
		t.Fatal(err)
	}
	asnGT, err := TraceASNPath(cn2GT)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asnGIA, asnGT) {
		t.Fatalf("expected identical ASN paths for GIA vs GT test: %v vs %v", asnGIA, asnGT)
	}
	if !RouteChanged(asnGIA, cn2GIA, asnGT, cn2GT) {
		t.Fatal("RouteChanged missed CN2 GIA -> CN2 GT change within identical ASN path")
	}
	if RouteChanged(asnGIA, cn2GIA, asnGIA, cn2GIA) {
		t.Fatal("RouteChanged reported change for identical trace")
	}

	cug9929 := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			testTraceHop(1, "45.1.2.3", "AS137409", "globalsecurelayer.com", "GSL Networks"),
			testTraceHop(2, "203.160.1.1", "AS10099", "chinaunicomglobal.com", "China Unicom Global"),
			testTraceHop(3, "218.105.2.1", "AS9929", "chinaunicom.cn", "CUII"),
			testTraceHop(4, "112.64.1.1", "AS4837", "chinaunicom.cn", "Shanghai Unicom"),
		},
	}
	got9929 := AnalyzeTrace(cug9929)
	if !got9929.Complete || got9929.Line != "CUG → 9929" || !reflect.DeepEqual(got9929.Networks, []string{"GSL", "CUG", "9929"}) || !reflect.DeepEqual(got9929.Transits, []string{"GSL"}) {
		t.Fatalf("CUG 9929 analysis = %+v", got9929)
	}

	cmin2 := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			testTraceHop(1, "87.245.233.1", "AS9002", "retn.net", "RETN"),
			testTraceHop(2, "223.120.128.1", "AS58807", "cmi.chinamobile.com", "CMIN2"),
			testTraceHop(3, "221.183.1.1", "AS9808", "chinamobile.com", "CMNET"),
		},
	}
	gotCMIN2 := AnalyzeTrace(cmin2)
	if !gotCMIN2.Complete || gotCMIN2.Line != "CMIN2" || !reflect.DeepEqual(gotCMIN2.Networks, []string{"RETN", "CMIN2", "CMNET"}) || !reflect.DeepEqual(gotCMIN2.Transits, []string{"RETN"}) {
		t.Fatalf("CMIN2 analysis = %+v", gotCMIN2)
	}

	cmi := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			testTraceHop(1, "103.5.6.7", "AS38136", "akari.hk", "Akari"),
			testTraceHop(2, "223.120.2.1", "AS58453", "cmi.chinamobile.com", "CMI"),
			testTraceHop(3, "221.183.55.1", "AS9808", "chinamobile.com", "CMNET"),
		},
	}
	gotCMI := AnalyzeTrace(cmi)
	if !gotCMI.Complete || gotCMI.Line != "CMI" || !reflect.DeepEqual(gotCMI.Networks, []string{"Akari", "CMI", "CMNET"}) {
		t.Fatalf("CMI analysis = %+v", gotCMI)
	}

	// Incomplete trace with a timed-out hop keeps CN2 conservative (never overclaims CN2 GIA).
	incompleteCN2 := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			testTraceHop(1, "59.43.130.1", "AS4809", "chinatelecom.cn", "China Telecom"),
			{Hop: 2, Addresses: []string{}, Probes: []model.NetworkTraceProbe{{Timeout: true}}},
			testTraceHop(3, "219.141.136.10", "AS4134", "chinatelecom.cn", "Beijing Telecom"),
		},
	}
	gotIncomplete := AnalyzeTrace(incompleteCN2)
	if gotIncomplete.Complete || gotIncomplete.Line != "CN2" || !reflect.DeepEqual(gotIncomplete.Networks, []string{"CN2"}) {
		t.Fatalf("incomplete CN2 analysis = %+v", gotIncomplete)
	}

	// IXP fallback token when ASN is not in static map.
	ixpTrace := model.NetworkTraceResult{
		Reached: true,
		Hops: []model.NetworkTraceHop{
			testTraceHop(1, "123.255.90.1", "AS65001", "hkix.net", "HKIX"),
		},
	}
	gotIXP := AnalyzeTrace(ixpTrace)
	if !reflect.DeepEqual(gotIXP.Networks, []string{"HKIX"}) || !reflect.DeepEqual(gotIXP.Transits, []string{"HKIX"}) {
		t.Fatalf("IXP fallback analysis = %+v", gotIXP)
	}
}
