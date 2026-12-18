package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

type huaweiDNSTransport func(*http.Request) (*http.Response, error)

func (f huaweiDNSTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHuaweiDNSRequestSignature(t *testing.T) {
	payload := []byte(`{"name":"example.com."}`)
	req, err := http.NewRequest(http.MethodPost, "https://dns.cn-north-4.myhuaweicloud.com/v2/zones?tag=z&name=example.com.&tag=a+b", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	signHuaweiDNSRequest(req, payload, "test-ak", "test-sk", time.Date(2026, 9, 20, 1, 2, 3, 0, time.UTC))
	want := "SDK-HMAC-SHA256 Access=test-ak, SignedHeaders=host;x-sdk-date, Signature=fb03582579c3f770a084f72f7b555d247c4bb151f9a9940c7b8a05ad16db8466"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("signature = %s", got)
	}
	if req.Header.Get("X-Sdk-Date") != "20260920T010203Z" || req.Header.Get("X-Auth-Token") != "" {
		t.Fatal("incorrect authentication headers")
	}
}

func TestHuaweiDNSAutomaticRegionAndWrite(t *testing.T) {
	for _, region := range huaweiDNSRegions {
		t.Run(region.id, func(t *testing.T) {
			for _, explicitID := range []string{"", "zone-1"} {
				reads, writes := 0, 0
				host := "dns." + region.id + ".myhuaweicloud.com"
				client := &http.Client{Transport: huaweiDNSTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Scheme != "https" {
						t.Fatal("discovery must use HTTPS")
					}
					body := `{"zones":[]}`
					if r.Method == http.MethodGet {
						reads++
						if r.URL.Path != "/v2/zones" || r.URL.Query().Get("type") != "public" || r.URL.Query().Get("name") != "example.com." {
							t.Fatalf("unexpected discovery %s", r.URL)
						}
						if r.URL.Host == host {
							body = `{"zones":[{"id":"zone-1","name":"EXAMPLE.COM."}]}`
						}
					} else {
						writes++
						if r.Method != http.MethodPost || r.URL.Host != host || r.URL.Path != "/v2.1/zones/zone-1/recordsets" {
							t.Fatalf("write used wrong endpoint: %s %s", r.Method, r.URL)
						}
						body = `{"id":"record-1","line":"default_view"}`
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				})}
				p := &huaweiDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ZoneName: "example.com", ZoneID: explicitID}, httpClient: client}, accessKeyID: "test-ak", secretAccessKey: "test-sk"}
				if err := p.Verify(context.Background()); err != nil {
					t.Fatal(err)
				}
				before := reads
				if _, err := p.UpsertRecord(context.Background(), model.DNSRecord{Type: "A", Name: "www.example.com", Content: "192.0.2.1"}); err != nil {
					t.Fatal(err)
				}
				if reads != before || writes != 1 || p.region != region.id {
					t.Fatalf("reads %d -> %d, writes %d, region %s", before, reads, writes, p.region)
				}
			}
		})
	}
}

func TestHuaweiDNSDiscoveryFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"invalid credentials", 401, `{"message":"invalid access key"}`},
		{"no permissions", 403, `{"message":"forbidden"}`},
		{"wrong zone ID", 200, `{"zones":[{"id":"another-id","name":"example.com."}]}`},
		{"wrong domain", 200, `{"zones":[{"id":"zone-1","name":"other.example."}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			p := &huaweiDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ZoneName: "example.com", ZoneID: "zone-1"}, httpClient: &http.Client{Transport: huaweiDNSTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet {
					t.Fatal("discovery failure must not mutate DNS")
				}
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}, accessKeyID: "test-ak", secretAccessKey: "test-sk"}
			if err := p.Verify(context.Background()); err == nil || p.resolvedZoneID != "" || p.region != "" {
				t.Fatalf("unexpected verification success/state: %v", err)
			}
			if calls != len(huaweiDNSRegions) {
				t.Fatalf("tried %d endpoints", calls)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := p.Verify(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation: %v", err)
			}
			if calls != len(huaweiDNSRegions) {
				t.Fatal("cancelled discovery made requests")
			}
		})
	}
}

func TestHuaweiDNSConfigRequiresAccessKeys(t *testing.T) {
	if err := validateDNSProviderConfig(model.DNSProviderHuaweiCloud, map[string]string{"access_key_id": "ak", "secret_access_key": "sk"}); err != nil {
		t.Fatal(err)
	}
	for _, config := range []map[string]string{
		{"username": "user", "password": "password", "domain_name": "account", "region": "cn-north-4"},
		{"access_key_id": "ak"},
		{"secret_access_key": "sk"},
	} {
		if err := validateDNSProviderConfig(model.DNSProviderHuaweiCloud, config); err == nil {
			t.Fatal("incomplete AK/SK accepted")
		}
	}
}

func TestHuaweiDNSRecordLineCRUDAndLineSwitch(t *testing.T) {
	type rs struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Type        string   `json:"type"`
		TTL         int      `json:"ttl"`
		Records     []string `json:"records"`
		Status      string   `json:"status"`
		Description string   `json:"description"`
		Line        string   `json:"line"`
	}
	var mu sync.Mutex
	records := map[string]rs{
		"rs-default": {ID: "rs-default", Name: "edge.example.com.", Type: "A", TTL: 300, Records: []string{"198.51.100.1"}, Status: "ACTIVE", Line: "default_view"},
		"rs-dx":      {ID: "rs-dx", Name: "edge.example.com.", Type: "A", TTL: 300, Records: []string{"203.0.113.1"}, Status: "ACTIVE", Line: "Dianxin"},
	}
	nextID := 1
	failDeleteID := ""
	var putHadLine bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2.1/zones/zone-1/recordsets":
			filterName := r.URL.Query().Get("name")
			out := make([]rs, 0, len(records))
			for _, item := range records {
				if filterName != "" && !strings.EqualFold(item.Name, filterName) {
					continue
				}
				out = append(out, item)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": out})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2.1/zones/zone-1/recordsets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v2.1/zones/zone-1/recordsets/")
			item, ok := records[id]
			if !ok {
				http.Error(w, "not found", 404)
				return
			}
			_ = json.NewEncoder(w).Encode(item)
		case r.Method == http.MethodPost && r.URL.Path == "/v2.1/zones/zone-1/recordsets":
			var body struct {
				Name        string   `json:"name"`
				Type        string   `json:"type"`
				TTL         int      `json:"ttl"`
				Records     []string `json:"records"`
				Line        string   `json:"line"`
				Description string   `json:"description"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			id := fmt.Sprintf("rs-new-%d", nextID)
			nextID++
			created := rs{ID: id, Name: body.Name, Type: body.Type, TTL: body.TTL, Records: body.Records, Status: "ACTIVE", Description: body.Description, Line: body.Line}
			records[id] = created
			_ = json.NewEncoder(w).Encode(created)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v2.1/zones/zone-1/recordsets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v2.1/zones/zone-1/recordsets/")
			item, ok := records[id]
			if !ok {
				http.Error(w, "not found", 404)
				return
			}
			var raw map[string]any
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if _, hasLine := raw["line"]; hasLine {
				putHadLine = true
			}
			item.Name = stringValueAny(raw["name"])
			item.Type = stringValueAny(raw["type"])
			item.TTL = intValueAny(raw["ttl"])
			item.Description = stringValueAny(raw["description"])
			if vals, ok := raw["records"].([]any); ok {
				item.Records = nil
				for _, v := range vals {
					item.Records = append(item.Records, stringValueAny(v))
				}
			}
			records[id] = item
			_ = json.NewEncoder(w).Encode(item)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v2.1/zones/zone-1/recordsets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v2.1/zones/zone-1/recordsets/")
			if id == failDeleteID {
				http.Error(w, "delete rejected", 500)
				return
			}
			delete(records, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, r.Method+" "+r.URL.Path, 404)
		}
	}))
	defer server.Close()

	p := &huaweiDNSProvider{
		dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 5, ZoneName: "example.com", ZoneID: "zone-1"}, httpClient: server.Client()},
		accessKeyID:     "ak",
		secretAccessKey: "sk",
		region:          "cn-north-4",
		resolvedZoneID:  "zone-1",
		dnsEndpoint:     server.URL,
	}

	listed, err := p.ListRecords(context.Background())
	if err != nil || len(listed) != 2 {
		t.Fatalf("list=%#v err=%v", listed, err)
	}
	byLine := map[string]model.DNSRecord{}
	for _, rec := range listed {
		byLine[rec.Line] = rec
	}
	if byLine["default_view"].Content != "198.51.100.1" || byLine["Dianxin"].Content != "203.0.113.1" {
		t.Fatalf("unexpected lines: %#v", byLine)
	}

	// Create on Unicom line
	created, err := p.UpsertRecord(context.Background(), model.DNSRecord{Type: "A", Name: "edge.example.com", Content: "203.0.113.2", Line: "Liantong", TTL: 300})
	if err != nil || created.ID == "" || created.Line != "Liantong" {
		t.Fatalf("create Liantong=%#v err=%v", created, err)
	}

	// Update omitting Line must preserve existing line in-place via PUT without line field
	updated, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: created.ID, Type: "A", Name: "edge.example.com", Content: "203.0.113.22", TTL: 600})
	if err != nil || updated.ID != created.ID || updated.Line != "Liantong" || putHadLine {
		t.Fatalf("in-place update=%#v putHadLine=%v err=%v", updated, putHadLine, err)
	}

	// Switch line Liantong -> Yidong: creates new recordset then deletes old one
	oldID := updated.ID
	switched, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: oldID, Type: "A", Name: "edge.example.com", Content: "203.0.113.33", Line: "Yidong", TTL: 300})
	if err != nil || switched.ID == oldID || switched.Line != "Yidong" {
		t.Fatalf("switch line=%#v oldID=%s err=%v", switched, oldID, err)
	}
	mu.Lock()
	_, oldStillThere := records[oldID]
	_, newExists := records[switched.ID]
	mu.Unlock()
	if oldStillThere || !newExists {
		t.Fatalf("switch line state mismatch: oldStillThere=%v newExists=%v", oldStillThere, newExists)
	}

	// Rollback created record if deleting previous record fails during line switch
	mu.Lock()
	failDeleteID = switched.ID
	beforeCount := len(records)
	mu.Unlock()
	if _, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: switched.ID, Type: "A", Name: "edge.example.com", Content: "203.0.113.44", Line: "Dianxin_Guangdong", TTL: 300}); err == nil {
		t.Fatal("expected line switch failure when old delete fails")
	}
	mu.Lock()
	afterCount := len(records)
	failDeleteID = ""
	mu.Unlock()
	if afterCount != beforeCount {
		t.Fatalf("rollback failed to delete newly created recordset: %d -> %d", beforeCount, afterCount)
	}
}

func TestHuaweiACMETXTIgnoresCarrierLines(t *testing.T) {
	var createdLine string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2.1/zones/zone-1/recordsets" {
			http.Error(w, r.Method+" "+r.URL.Path, 404)
			return
		}
		var payload struct {
			Line    string   `json:"line"`
			Records []string `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		createdLine = payload.Line
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "acme-default", "line": payload.Line})
	}))
	defer server.Close()

	p := &huaweiDNSProvider{
		dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 3, ZoneName: "example.com", ZoneID: "zone-1"}, httpClient: server.Client()},
		region:          "cn-north-4",
		resolvedZoneID:  "zone-1",
		accessKeyID:     "ak",
		secretAccessKey: "sk",
		dnsEndpoint:     server.URL,
	}
	existing := []model.DNSRecord{{ID: "carrier-txt", Type: "TXT", Name: "_acme-challenge.example.com", Content: "carrier-only", Line: "Dianxin", TTL: 300}}
	cleanup, err := p.addTXTValue(context.Background(), model.DNSRecord{Type: "TXT", Name: "_acme-challenge.example.com", Content: "acme-token", TTL: 60}, existing)
	if err != nil || cleanup == nil {
		t.Fatalf("addTXTValue err=%v", err)
	}
	if createdLine != model.HuaweiDNSDefaultLine {
		t.Fatalf("ACME TXT created on line %q, want %q", createdLine, model.HuaweiDNSDefaultLine)
	}
}

func TestHuaweiDNSListLinesLivePartialAndFallback(t *testing.T) {
	t.Run("live system custom and group lines", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/zones":
				_ = json.NewEncoder(w).Encode(map[string]any{"zones": []map[string]any{{"id": "zone-1", "name": "example.com."}}})
			case "/v2.1/system-lines":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"lines": []map[string]any{
						{"id": "default_view", "name": "全网默认"},
						{"id": "Dianxin", "father_id": "ISP", "name": "电信"},
						{"id": "Dianxin_Guangdong", "father_id": "Dianxin", "name": "广东"},
						{"id": "CN_Beijing", "father_id": "CN", "name": "北京"},
					},
					"metadata": map[string]any{"total_count": 4},
				})
			case "/v2.1/customlines":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"lines": []map[string]any{
						{"line_id": "cust_vip", "name": "VIP 专享", "status": "ACTIVE"},
						{"line_id": "cust_old", "name": "已停用", "status": "ERROR"},
					},
					"metadata": map[string]any{"total_count": 2},
				})
			case "/v2.1/linegroups":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"linegroups": []map[string]any{
						{"line_id": "grp_south", "name": "华南三网", "status": "ACTIVE"},
					},
					"metadata": map[string]any{"total_count": 1},
				})
			default:
				http.Error(w, r.URL.Path, 404)
			}
		}))
		defer server.Close()
		p := &huaweiDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 1, ZoneName: "example.com"}, httpClient: server.Client()}, accessKeyID: "ak", secretAccessKey: "sk", dnsEndpoint: server.URL}
		res, err := p.ListLines(context.Background())
		if err != nil || res.Source != "live" || !res.Supported {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		byID := map[string]model.DNSLineOption{}
		for _, item := range res.Lines {
			byID[item.ID] = item
		}
		if byID["Dianxin_Guangdong"].Category != "isp" || byID["Dianxin_Guangdong"].ParentID != "Dianxin" {
			t.Fatalf("sub-isp line=%+v", byID["Dianxin_Guangdong"])
		}
		if byID["cust_vip"].Category != "custom" || byID["cust_vip"].Name != "VIP 专享" {
			t.Fatalf("custom line=%+v", byID["cust_vip"])
		}
		if _, exists := byID["cust_old"]; exists {
			t.Fatal("non-ACTIVE custom line must be skipped")
		}
		if byID["grp_south"].Category != "group" {
			t.Fatalf("line group=%+v", byID["grp_south"])
		}
	})

	t.Run("fallback to presets when system lines fail", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v2/zones" {
				_ = json.NewEncoder(w).Encode(map[string]any{"zones": []map[string]any{{"id": "zone-1", "name": "example.com."}}})
				return
			}
			http.Error(w, "forbidden", 403)
		}))
		defer server.Close()
		p := &huaweiDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 1, ZoneName: "example.com"}, httpClient: server.Client()}, accessKeyID: "ak", secretAccessKey: "sk", dnsEndpoint: server.URL}
		res, err := p.ListLines(context.Background())
		if err != nil || res.Source != "preset" || res.Warning == "" || len(res.Lines) != len(huaweiDNSPresetLineList) {
			t.Fatalf("fallback res=%+v err=%v", res, err)
		}
	})
}

func TestHuaweiProbeDDNSMultiCarrierInboundIsolationAndMCP(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")

	type rs struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Type        string   `json:"type"`
		TTL         int      `json:"ttl"`
		Records     []string `json:"records"`
		Status      string   `json:"status"`
		Description string   `json:"description"`
		Line        string   `json:"line"`
	}
	var mu sync.Mutex
	storeRS := map[string]rs{}
	nextRS := 1
	systemLineCalls := 0

	huaweiAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{"zones": []map[string]any{{"id": "hw-zone-1", "name": "example.com."}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2.1/system-lines":
			systemLineCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lines": []map[string]any{
					{"id": "default_view", "name": "全网默认"},
					{"id": "Dianxin", "father_id": "ISP", "name": "电信"},
					{"id": "Liantong", "father_id": "ISP", "name": "联通"},
					{"id": "Yidong", "father_id": "ISP", "name": "移动"},
					{"id": "Dianxin_Guangdong", "father_id": "Dianxin", "name": "广东"},
				},
				"metadata": map[string]any{"total_count": 5},
			})
		case r.Method == http.MethodGet && (r.URL.Path == "/v2.1/customlines" || r.URL.Path == "/v2.1/linegroups"):
			_ = json.NewEncoder(w).Encode(map[string]any{"lines": []any{}, "linegroups": []any{}, "metadata": map[string]any{"total_count": 0}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2.1/zones/hw-zone-1/recordsets":
			filterName := r.URL.Query().Get("name")
			out := make([]rs, 0, len(storeRS))
			for _, item := range storeRS {
				if filterName != "" && !strings.EqualFold(item.Name, filterName) {
					continue
				}
				out = append(out, item)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": out})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2.1/zones/hw-zone-1/recordsets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v2.1/zones/hw-zone-1/recordsets/")
			item, ok := storeRS[id]
			if !ok {
				http.Error(w, "not found", 404)
				return
			}
			_ = json.NewEncoder(w).Encode(item)
		case r.Method == http.MethodPost && r.URL.Path == "/v2.1/zones/hw-zone-1/recordsets":
			var body struct {
				Name        string   `json:"name"`
				Type        string   `json:"type"`
				TTL         int      `json:"ttl"`
				Records     []string `json:"records"`
				Line        string   `json:"line"`
				Description string   `json:"description"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := fmt.Sprintf("hw-rs-%d", nextRS)
			nextRS++
			item := rs{ID: id, Name: body.Name, Type: body.Type, TTL: body.TTL, Records: body.Records, Status: "ACTIVE", Description: body.Description, Line: body.Line}
			storeRS[id] = item
			_ = json.NewEncoder(w).Encode(item)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v2.1/zones/hw-zone-1/recordsets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v2.1/zones/hw-zone-1/recordsets/")
			item, ok := storeRS[id]
			if !ok {
				http.Error(w, "not found", 404)
				return
			}
			var body struct {
				Name        string   `json:"name"`
				Type        string   `json:"type"`
				TTL         int      `json:"ttl"`
				Records     []string `json:"records"`
				Description string   `json:"description"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			item.Name, item.Type, item.TTL, item.Records, item.Description = body.Name, body.Type, body.TTL, body.Records, body.Description
			storeRS[id] = item
			_ = json.NewEncoder(w).Encode(item)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v2.1/zones/hw-zone-1/recordsets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v2.1/zones/hw-zone-1/recordsets/")
			delete(storeRS, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, r.Method+" "+r.URL.Path, 404)
		}
	}))
	defer huaweiAPI.Close()
	srv.dnsEndpoints.huaweiDNS = huaweiAPI.URL

	admin := &model.User{Username: "root", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "33333333-3333-4333-8333-333333333333", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	principal := userAutomationPrincipal(t, db, admin.ID)

	srvA := &model.Server{Name: "telecom-node", PublicIPv4: "203.0.113.10", PublicIPv6: "2001:db8::10", ListenIP: "::", Status: model.ServerOnline, AgentID: "agent-a"}
	srvB := &model.Server{Name: "unicom-node", PublicIPv4: "198.51.100.20", ListenIP: "0.0.0.0", Status: model.ServerOnline, AgentID: "agent-b"}
	for _, node := range []*model.Server{srvA, srvB} {
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
	}

	verified := time.Now().UTC()
	encHW, err := security.EncryptSecret("test-secret", "dns-credential", `{"access_key_id":"ak","secret_access_key":"sk"}`)
	if err != nil {
		t.Fatal(err)
	}
	hwCred := &model.DNSCredential{Name: "huawei", Provider: model.DNSProviderHuaweiCloud, Enabled: true, VerifiedAt: &verified, ConfigEncrypted: encHW, Zones: []model.DNSCredentialZone{{ZoneName: "example.com", ProviderZoneID: "hw-zone-1"}}}
	if err := db.CreateDNSCredential(ctx, hwCred); err != nil {
		t.Fatal(err)
	}
	encCF, err := security.EncryptSecret("test-secret", "dns-credential", `{"api_token":"cf-token"}`)
	if err != nil {
		t.Fatal(err)
	}
	cfCred := &model.DNSCredential{Name: "cf", Provider: model.DNSProviderCloudflare, Enabled: true, VerifiedAt: &verified, ConfigEncrypted: encCF, Zones: []model.DNSCredentialZone{{ZoneName: "cf.example", ProviderZoneID: "cf-zone-1"}}}
	if err := db.CreateDNSCredential(ctx, cfCred); err != nil {
		t.Fatal(err)
	}

	// 1. MCP dns_lines.list (live + cached + refresh + non-huawei unsupported)
	linesRaw, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d}`, hwCred.Zones[0].ID)))
	if err != nil {
		t.Fatalf("dns_lines.list err=%v", err)
	}
	linesRes := linesRaw.(dnsLineListResult)
	if linesRes.Source != "live" || !linesRes.Supported || systemLineCalls != 1 {
		t.Fatalf("first dns_lines.list=%+v calls=%d", linesRes, systemLineCalls)
	}
	if _, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_credential_id":%d}`, hwCred.ID))); err != nil {
		t.Fatal(err)
	}
	if systemLineCalls != 1 {
		t.Fatalf("expected cached lines call, got %d calls", systemLineCalls)
	}
	if _, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_credential_id":%d,"refresh":true}`, hwCred.ID))); err != nil {
		t.Fatal(err)
	}
	if systemLineCalls != 2 {
		t.Fatalf("expected refresh to bypass cache, got %d calls", systemLineCalls)
	}
	cfLinesRaw, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d}`, cfCred.Zones[0].ID)))
	if err != nil {
		t.Fatal(err)
	}
	if cfRes := cfLinesRaw.(dnsLineListResult); cfRes.Supported || cfRes.Source != "unsupported" {
		t.Fatalf("non-huawei lines=%+v", cfRes)
	}

	// 2. MCP dns_records.create rejects line on Cloudflare, succeeds on Huawei and migrates metadata on line switch
	if _, err := srv.dnsRecordAutomationValidate(ctx, principal, json.RawMessage(fmt.Sprintf(`{"record":{"dns_zone_id":%d,"type":"A","name":"a.cf.example","content":"1.1.1.1","line":"Dianxin"}}`, cfCred.Zones[0].ID)), "dns_records.create"); err == nil {
		t.Fatal("Cloudflare accepted DNS line")
	}
	createRes, err := srv.applyDNSRecordOperation(ctx, principal, json.RawMessage(fmt.Sprintf(`{"record":{"dns_zone_id":%d,"type":"A","name":"manual.example.com","content":"192.0.2.10","line":"Dianxin","comment":"电信手填"}}`, hwCred.Zones[0].ID)), "dns_records.create")
	if err != nil {
		t.Fatalf("dns_records.create err=%v", err)
	}
	createdView := createRes.(map[string]any)["dns_record"].(map[string]any)
	firstID := createdView["id"].(string)
	if createdView["line"] != "Dianxin" {
		t.Fatalf("created view=%+v", createdView)
	}
	updateRes, err := srv.applyDNSRecordOperation(ctx, principal, json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d,"record_id":%q,"changes":{"dns_zone_id":%d,"type":"A","name":"manual.example.com","content":"192.0.2.10","line":"Liantong","comment":"改为联通"}}`, hwCred.Zones[0].ID, firstID, hwCred.Zones[0].ID)), "dns_records.update")
	if err != nil {
		t.Fatalf("dns_records.update line switch err=%v", err)
	}
	updatedView := updateRes.(map[string]any)["dns_record"].(map[string]any)
	secondID := updatedView["id"].(string)
	if secondID == firstID || updatedView["line"] != "Liantong" {
		t.Fatalf("updated view=%+v", updatedView)
	}
	meta, err := db.ListDNSRecordMetadata(ctx, hwCred.Zones[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, stale := meta[firstID]; stale || meta[secondID].Comment != "改为联通" {
		t.Fatalf("metadata not migrated on line switch: %+v", meta)
	}

	// 3. Multi-carrier ProbeDDNS on same domain + line change + reject non-Huawei line
	invalidDDNS := model.ProbeDDNSRecord{ServerID: srvA.ID, Name: "bad-cf", DNSCredentialID: &cfCred.ID, Domain: "edge.cf.example", Line: "Dianxin", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err := srv.prepareProbeDDNS(ctx, *srvA, &invalidDDNS); err == nil {
		t.Fatal("Cloudflare ProbeDDNS accepted line")
	}
	dxDDNS := model.ProbeDDNSRecord{ServerID: srvA.ID, Name: "电信入口", DNSCredentialID: &hwCred.ID, Domain: "edge.example.com", Line: "Dianxin", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	ltDDNS := model.ProbeDDNSRecord{ServerID: srvB.ID, Name: "联通入口", DNSCredentialID: &hwCred.ID, Domain: "edge.example.com", Line: "Liantong", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err := db.SaveProbeDDNS(ctx, *srvA, &dxDDNS); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveProbeDDNS(ctx, *srvB, &ltDDNS); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncProbeDDNS(ctx, dxDDNS); err != nil {
		t.Fatalf("sync dx DDNS: %v", err)
	}
	if err := srv.syncProbeDDNS(ctx, ltDDNS); err != nil {
		t.Fatalf("sync lt DDNS: %v", err)
	}

	// Change dxDDNS line from Dianxin -> Yidong with same IP; must recreate on Yidong
	dxDDNS, _ = db.GetProbeDDNS(ctx, dxDDNS.ID)
	dxDDNS.Line = "Yidong"
	if err := db.SaveProbeDDNS(ctx, *srvA, &dxDDNS); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncProbeDDNS(ctx, dxDDNS); err != nil {
		t.Fatalf("sync moved DDNS: %v", err)
	}

	// 4. Inbound sync on same domain operates strictly on default_view and never touches carrier lines
	inbound := &model.Inbound{ServerID: srvA.ID, Name: "dual", Protocol: model.ProtocolSS, ListenIP: "::", Port: 10001, EntryIPMode: model.EntryIPModeAuto, DNSSyncEnabled: true, DNSCredentialID: &hwCred.ID, DNSDomain: "edge.example.com", DNSRecordTypes: "both", ConfigJSON: `{"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng=="}`, Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.syncDNSInbounds(ctx, []model.Server{*srvA, *srvB}, []model.Inbound{*inbound}); err != nil {
		t.Fatalf("syncDNSInbounds failed with carrier lines present: %v", err)
	}

	// Verify Yidong, Liantong, and default_view (A+AAAA) all coexist
	edgeLines := map[string]int{}
	mu.Lock()
	for _, item := range storeRS {
		if item.Name == "edge.example.com." {
			edgeLines[item.Line+":"+item.Type]++
		}
	}
	mu.Unlock()
	for _, key := range []string{"Yidong:A", "Liantong:A", "default_view:A", "default_view:AAAA"} {
		if edgeLines[key] != 1 {
			t.Fatalf("missing %s in %+v", key, edgeLines)
		}
	}
	if edgeLines["Dianxin:A"] != 0 {
		t.Fatalf("old Dianxin record not deleted: %+v", edgeLines)
	}

	// Delete inbound DNS: must only delete default_view records and leave Yidong/Liantong intact!
	if err := srv.deleteDNSInboundRecords(ctx, *inbound); err != nil {
		t.Fatalf("deleteDNSInboundRecords: %v", err)
	}
	edgeLinesAfter := map[string]int{}
	mu.Lock()
	for _, item := range storeRS {
		if item.Name == "edge.example.com." {
			edgeLinesAfter[item.Line+":"+item.Type]++
		}
	}
	mu.Unlock()
	if edgeLinesAfter["default_view:A"] != 0 || edgeLinesAfter["default_view:AAAA"] != 0 || edgeLinesAfter["Yidong:A"] != 1 || edgeLinesAfter["Liantong:A"] != 1 {
		t.Fatalf("inbound delete touched carrier lines: %+v", edgeLinesAfter)
	}

	// 5. REST /api/v1/dns-lines and /api/v1/dns-records with line + credential cache invalidation
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/dns-lines?dns_zone_id=%d", hwCred.Zones[0].ID), nil)
	srv.dnsLines(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dns-lines status=%d body=%s", rec.Code, rec.Body.String())
	}
	var restLines dnsLineListResult
	if err := json.Unmarshal(rec.Body.Bytes(), &restLines); err != nil || !restLines.Supported || restLines.Source != "live" {
		t.Fatalf("GET /dns-lines body=%s err=%v", rec.Body.String(), err)
	}
	srv.invalidateDNSLineCache(hwCred.ID)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/dns-lines?dns_credential_id=%d", hwCred.ID), nil)
	srv.dnsLines(rec, req)
	if rec.Code != http.StatusOK || systemLineCalls != 3 {
		t.Fatalf("after cache invalidation status=%d calls=%d", rec.Code, systemLineCalls)
	}
	// REST POST + PATCH switching line swaps metadata cleanly
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/dns-records?dns_zone_id=%d", hwCred.Zones[0].ID), strings.NewReader(`{"type":"A","name":"rest.example.com","content":"198.51.100.50","line":"Dianxin","ttl":300,"comment":"电信 REST"}`))
	srv.dnsRecords(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /dns-records status=%d body=%s", rec.Code, rec.Body.String())
	}
	var postResp struct {
		Record model.DNSRecord `json:"dns_record"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &postResp); err != nil || postResp.Record.Line != "Dianxin" {
		t.Fatalf("POST /dns-records resp=%+v err=%v", postResp, err)
	}
	rec = httptest.NewRecorder()
	patchBody := fmt.Sprintf(`{"id":%q,"type":"A","name":"rest.example.com","content":"198.51.100.51","line":"Yidong","ttl":300,"comment":"移动 REST"}`, postResp.Record.ID)
	req = httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/v1/dns-records?dns_zone_id=%d", hwCred.Zones[0].ID), strings.NewReader(patchBody))
	srv.dnsRecords(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /dns-records status=%d body=%s", rec.Code, rec.Body.String())
	}
	var patchResp struct {
		Record model.DNSRecord `json:"dns_record"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &patchResp); err != nil || patchResp.Record.ID == postResp.Record.ID || patchResp.Record.Line != "Yidong" {
		t.Fatalf("PATCH /dns-records resp=%+v err=%v", patchResp, err)
	}
}
