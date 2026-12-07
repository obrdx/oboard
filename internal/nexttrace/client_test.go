package nexttrace

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestFillQueriesOnlyUnattributedPublicHopsWithV4Token(t *testing.T) {
	var queried atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v4/ipGeo" || r.Header.Get("X-NextTrace-Token") != "secret" {
			http.Error(w, "denied", 403)
			return
		}
		queried.Add(1)
		ip := r.URL.Query().Get("ip")
		if ip != "8.8.8.8" {
			t.Errorf("queried %s", ip)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ip": ip, "asnumber": "15169", "owner": "Google", "country": "美国"})
	}))
	defer server.Close()
	client := New(time.Now, "")
	client.SetToken("secret")
	client.endpoint = server.URL
	trace := model.NetworkTraceResult{Hops: []model.NetworkTraceHop{
		{Hop: 1, Addresses: []string{"10.0.0.1"}},
		{Hop: 2, Addresses: []string{"1.1.1.1"}, Geography: []model.NetworkTraceGeography{{Address: "1.1.1.1", ASN: "AS13335"}}},
		{Hop: 3, Addresses: []string{"8.8.8.8"}},
	}}
	if err := client.Fill(t.Context(), &trace); err != nil {
		t.Fatal(err)
	}
	got := trace.Hops[2].Geography
	if queried.Load() != 1 || len(got) != 1 || got[0].ASN != "AS15169" || got[0].Source != SourceController || len(trace.Hops[1].Geography) != 1 {
		t.Fatalf("queried=%d hops=%+v", queried.Load(), trace.Hops)
	}
	trace.Hops[2].Geography = nil
	if err := client.Fill(t.Context(), &trace); err != nil || queried.Load() != 1 || !reflect.DeepEqual(trace.Hops[2].Geography, got) {
		t.Fatalf("cache not reused: queried=%d", queried.Load())
	}
}

func TestNextTraceChallengeBounds(t *testing.T) {
	for raw, want := range map[string][]string{"35": {"5", "7"}, "10403": {"101", "103"}} {
		if got, err := solveChallenge(t.Context(), raw); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s got=%v err=%v", raw, got, err)
		}
	}
	for _, raw := range []string{"0", "13", "-1"} {
		if _, err := solveChallenge(t.Context(), raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestFillReplacesEmptyASNEntryCanonicalizesIPv6AndTestBypassesCache(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		tok := r.Header.Get("X-NextTrace-Token")
		if tok == "rate-limited" {
			http.Error(w, "too many", http.StatusTooManyRequests)
			return
		}
		if tok != "saved-tok" && tok != "override-tok" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		ip := r.URL.Query().Get("ip")
		_ = json.NewEncoder(w).Encode(map[string]any{"ip": ip, "asnumber": "13335", "owner": "Cloudflare", "country": "US"})
	}))
	defer server.Close()

	client := New(time.Now, "saved-tok")
	client.endpoint = server.URL

	// 1. Existing Geography entry with empty ASN must be replaced in place (no duplicate),
	//    and non-canonical IPv6 must match canonical provider response.
	trace := model.NetworkTraceResult{Hops: []model.NetworkTraceHop{
		{
			Hop:       1,
			Addresses: []string{"2606:4700:4700:0000:0000:0000:0000:1111"},
			Geography: []model.NetworkTraceGeography{{Address: "2606:4700:4700::1111", Country: "US"}},
		},
	}}
	if err := client.Fill(t.Context(), &trace); err != nil {
		t.Fatal(err)
	}
	if len(trace.Hops[0].Geography) != 1 || trace.Hops[0].Geography[0].ASN != "AS13335" || trace.Hops[0].Geography[0].Source != SourceController {
		t.Fatalf("expected single updated geography entry, got %+v", trace.Hops[0].Geography)
	}

	// 2. Test() bypasses 24h cache and uses tokenOverride without mutating stored token/cooldown.
	beforeHits := hits.Load()
	geo, err := client.Test(t.Context(), "2606:4700:4700:0000:0000:0000:0000:1111", "override-tok")
	if err != nil || geo.ASN != "AS13335" || hits.Load() != beforeHits+1 {
		t.Fatalf("Test did not bypass cache with override token: geo=%+v err=%v hits=%d", geo, err, hits.Load())
	}
	if _, err := client.Test(t.Context(), "1.1.1.1", "rate-limited"); err == nil {
		t.Fatal("expected 429 error from rate-limited token")
	}
	// Stored cooldown must remain clear after ephemeral Test() 429.
	client.mu.Lock()
	if !client.cooldown.IsZero() || client.v4Token != "saved-tok" {
		client.mu.Unlock()
		t.Fatalf("Test mutated client cooldown or stored token")
	}
	client.mu.Unlock()

	// 3. Concurrent Fill() receiving 429 must be race-free (verified with -race).
	client.SetToken("rate-limited")
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := model.NetworkTraceResult{Hops: []model.NetworkTraceHop{{Hop: 1, Addresses: []string{"8.8.8.8"}}}}
			_ = client.Fill(t.Context(), &tr)
		}()
	}
	wg.Wait()
}
