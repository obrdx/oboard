package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

func testMapString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return stringValueAny(v)
}

func TestAliDNSRecordLineCRUDAndLineDiscovery(t *testing.T) {
	type aliRec struct {
		RecordId string `json:"RecordId"`
		RR       string `json:"RR"`
		Type     string `json:"Type"`
		Value    string `json:"Value"`
		Line     string `json:"Line"`
		TTL      int    `json:"TTL"`
		Status   string `json:"Status"`
		Remark   string `json:"Remark"`
	}
	var mu sync.Mutex
	records := map[string]aliRec{
		"ali-1": {RecordId: "ali-1", RR: "edge", Type: "A", Value: "198.51.100.1", Line: "default", TTL: 300, Status: "ENABLE"},
		"ali-2": {RecordId: "ali-2", RR: "edge", Type: "A", Value: "203.0.113.1", Line: "telecom", TTL: 300, Status: "ENABLE"},
	}
	nextID := 3
	infoCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		switch q.Get("Action") {
		case "DescribeDomainRecords":
			out := make([]aliRec, 0, len(records))
			for _, rec := range records {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"TotalCount":    len(out),
				"DomainRecords": map[string]any{"Record": out},
			})
		case "DescribeDomainRecordInfo":
			infoCalls++
			rec, ok := records[q.Get("RecordId")]
			if !ok {
				w.WriteHeader(404)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": "DomainRecordNotBelongToUser", "Message": "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
		case "AddDomainRecord":
			id := fmt.Sprintf("ali-%d", nextID)
			nextID++
			ttl, _ := strconv.Atoi(q.Get("TTL"))
			line := q.Get("Line")
			if line == "" {
				line = "default"
			}
			records[id] = aliRec{RecordId: id, RR: q.Get("RR"), Type: q.Get("Type"), Value: q.Get("Value"), Line: line, TTL: ttl, Status: "ENABLE"}
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": id})
		case "UpdateDomainRecord":
			id := q.Get("RecordId")
			rec, ok := records[id]
			if !ok {
				w.WriteHeader(404)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": "DomainRecordNotBelongToUser", "Message": "not found"})
				return
			}
			ttl, _ := strconv.Atoi(q.Get("TTL"))
			line := q.Get("Line")
			if line == "" {
				line = "default" // mirrors AliDNS resetting omitted Line to default
			}
			rec.RR, rec.Type, rec.Value, rec.Line, rec.TTL = q.Get("RR"), q.Get("Type"), q.Get("Value"), line, ttl
			records[id] = rec
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": id})
		case "UpdateDomainRecordRemark":
			id := q.Get("RecordId")
			if rec, ok := records[id]; ok {
				rec.Remark = q.Get("Remark")
				records[id] = rec
			}
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case "DescribeSupportLines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"RecordLines": map[string]any{
					"RecordLine": []map[string]any{
						{"LineCode": "default", "LineName": "默认", "LineDisplayName": "默认"},
						{"LineCode": "telecom", "LineName": "电信", "LineDisplayName": "中国电信", "FatherCode": "isp"},
						{"LineCode": "unicom", "LineName": "联通", "LineDisplayName": "中国联通", "FatherCode": "isp"},
						{"LineCode": "cn_telecom_gd", "LineName": "广东电信", "LineDisplayName": "广东电信", "FatherCode": "telecom"},
						{"LineCode": "baidu", "LineName": "百度", "LineDisplayName": "百度", "FatherCode": "search"},
						{"LineCode": "oversea", "LineName": "境外", "LineDisplayName": "境外"},
					},
				},
			})
		case "DescribeCustomLines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"TotalItems": 1,
				"TotalPages": 1,
				"CustomLines": []map[string]any{
					{"Code": "define_vip", "Name": "VIP 专线"},
				},
			})
		default:
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": "InvalidAction", "Message": q.Get("Action")})
		}
	}))
	defer server.Close()

	p := &aliDNSProvider{
		dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 1, ZoneName: "example.com"}, httpClient: server.Client()},
		accessKeyID:     "ak",
		accessKeySecret: "sk",
		apiBase:         server.URL,
	}

	listed, err := p.ListRecords(context.Background())
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListRecords=%#v err=%v", listed, err)
	}
	byLine := map[string]model.DNSRecord{}
	for _, item := range listed {
		byLine[item.Line] = item
	}
	if byLine["default"].Content != "198.51.100.1" || byLine["telecom"].Content != "203.0.113.1" {
		t.Fatalf("unexpected listed lines: %#v", byLine)
	}

	// Create on unicom line
	created, err := p.UpsertRecord(context.Background(), model.DNSRecord{Type: "A", Name: "edge.example.com", Content: "203.0.113.2", Line: "unicom", TTL: 300})
	if err != nil || created.ID == "" || created.Line != "unicom" {
		t.Fatalf("create unicom=%#v err=%v", created, err)
	}

	// Update omitting Line must call DescribeDomainRecordInfo and preserve unicom
	updated, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: created.ID, Type: "A", Name: "edge.example.com", Content: "203.0.113.22", TTL: 600})
	if err != nil || updated.ID != created.ID || updated.Line != "unicom" || infoCalls != 1 {
		t.Fatalf("preserve line update=%#v infoCalls=%d err=%v", updated, infoCalls, err)
	}

	// Update switching line unicom -> mobile in-place keeping same RecordId
	switched, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: created.ID, Type: "A", Name: "edge.example.com", Content: "203.0.113.33", Line: "mobile", TTL: 300})
	if err != nil || switched.ID != created.ID || switched.Line != "mobile" {
		t.Fatalf("switch line=%#v err=%v", switched, err)
	}
	mu.Lock()
	stored := records[created.ID]
	mu.Unlock()
	if stored.Line != "mobile" || stored.Value != "203.0.113.33" {
		t.Fatalf("stored after switch=%+v", stored)
	}

	// Live line discovery (support + custom lines)
	linesRes, err := p.ListLines(context.Background())
	if err != nil || !linesRes.Supported || linesRes.Source != "live" {
		t.Fatalf("ListLines=%+v err=%v", linesRes, err)
	}
	optByID := map[string]model.DNSLineOption{}
	for _, opt := range linesRes.Lines {
		optByID[opt.ID] = opt
	}
	if optByID["cn_telecom_gd"].Category != "isp" || optByID["cn_telecom_gd"].ParentID != "telecom" {
		t.Fatalf("sub-isp line=%+v", optByID["cn_telecom_gd"])
	}
	if optByID["define_vip"].Category != "custom" || optByID["define_vip"].Name != "VIP 专线" {
		t.Fatalf("custom line=%+v", optByID["define_vip"])
	}
	if optByID["baidu"].Category != "other" {
		t.Fatalf("search line=%+v", optByID["baidu"])
	}

	// Fallback to presets on API error
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": "Forbidden", "Message": "no permission"})
	}))
	defer errServer.Close()
	pErr := &aliDNSProvider{
		dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 1, ZoneName: "example.com"}, httpClient: errServer.Client()},
		accessKeyID:     "ak",
		accessKeySecret: "sk",
		apiBase:         errServer.URL,
	}
	fallbackRes, err := pErr.ListLines(context.Background())
	if err != nil || fallbackRes.Source != "preset" || fallbackRes.Warning == "" || len(fallbackRes.Lines) != len(aliDNSPresetLineList) {
		t.Fatalf("fallback=%+v err=%v", fallbackRes, err)
	}
}

func TestTencentDNSRecordLineCRUDAndLineDiscovery(t *testing.T) {
	type podRec struct {
		RecordId int64  `json:"RecordId"`
		Name     string `json:"Name"`
		Type     string `json:"Type"`
		Value    string `json:"Value"`
		Line     string `json:"Line"`
		LineId   string `json:"LineId"`
		TTL      int    `json:"TTL"`
		Status   string `json:"Status"`
		Remark   string `json:"Remark"`
	}
	var mu sync.Mutex
	records := map[int64]podRec{
		10: {RecordId: 10, Name: "edge", Type: "A", Value: "198.51.100.1", Line: "默认", LineId: "0", TTL: 600, Status: "ENABLE"},
		11: {RecordId: 11, Name: "edge", Type: "A", Value: "203.0.113.1", Line: "电信", LineId: "10=0", TTL: 600, Status: "ENABLE"},
	}
	nextID := int64(12)
	describeCalls := 0
	var lastCreatePayload, lastModifyPayload map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		switch r.Header.Get("X-TC-Action") {
		case "DescribeRecordList":
			out := make([]podRec, 0, len(records))
			for _, rec := range records {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordCountInfo": map[string]any{"TotalCount": len(out)},
					"RecordList":      out,
					"RequestId":       "req",
				},
			})
		case "DescribeRecord":
			describeCalls++
			id := int64(intValueAny(payload["RecordId"]))
			rec, ok := records[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"Error": map[string]any{"Code": "ResourceNotFound", "Message": "missing"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordInfo": map[string]any{
						"Id":           rec.RecordId,
						"SubDomain":    rec.Name,
						"RecordType":   rec.Type,
						"Value":        rec.Value,
						"RecordLine":   rec.Line,
						"RecordLineId": rec.LineId,
						"TTL":          rec.TTL,
					},
					"RequestId": "req",
				},
			})
		case "CreateRecord":
			lastCreatePayload = payload
			id := nextID
			nextID++
			line := testMapString(payload, "RecordLine")
			lineID := testMapString(payload, "RecordLineId")
			if lineID == "10=0-1" {
				line = "广东"
			}
			records[id] = podRec{
				RecordId: id,
				Name:     testMapString(payload, "SubDomain"),
				Type:     testMapString(payload, "RecordType"),
				Value:    testMapString(payload, "Value"),
				Line:     line,
				LineId:   lineID,
				TTL:      intValueAny(payload["TTL"]),
				Status:   "ENABLE",
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": id, "RequestId": "req"}})
		case "ModifyRecord":
			lastModifyPayload = payload
			id := int64(intValueAny(payload["RecordId"]))
			rec, ok := records[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"Error": map[string]any{"Code": "ResourceNotFound", "Message": "missing"}}})
				return
			}
			rec.Name = testMapString(payload, "SubDomain")
			rec.Type = testMapString(payload, "RecordType")
			rec.Value = testMapString(payload, "Value")
			rec.Line = testMapString(payload, "RecordLine")
			rec.LineId = testMapString(payload, "RecordLineId")
			rec.TTL = intValueAny(payload["TTL"])
			records[id] = rec
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": id, "RequestId": "req"}})
		case "ModifyRecordRemark":
			id := int64(intValueAny(payload["RecordId"]))
			if rec, ok := records[id]; ok {
				rec.Remark = stringValueAny(payload["Remark"])
				records[id] = rec
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req"}})
		case "DescribeRecordLineCategoryList":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"LineList": []tencentDNSLineItem{
						{LineName: "默认", LineID: "0", Useful: boolPtr(true)},
						{LineName: "运营商", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
							{LineName: "电信", LineID: "10=0", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
								{LineName: "广东", LineID: "10=0-1", Useful: boolPtr(true)},
								{LineName: "企业专享省", LineID: "10=0-9", Useful: boolPtr(false)},
							}},
							{LineName: "联通", LineID: "10=1", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
								{LineName: "广东", LineID: "10=1-1", Useful: boolPtr(true)},
							}},
							{LineName: "移动", LineID: "10=3", Useful: boolPtr(true)},
						}},
						{LineName: "自定义线路", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
							{LineName: "办公室出口", LineID: "1234=0", Useful: boolPtr(true)},
						}},
						{LineName: "自定义分组", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
							{LineName: "华南双线", LineID: "5678=0", Useful: boolPtr(true), Lines: []string{"10=0-1", "10=1-1"}},
						}},
						{LineName: "搜索引擎", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
							{LineName: "百度", LineID: "90=0", Useful: boolPtr(true)},
						}},
					},
					"RequestId": "req",
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req"}})
		}
	}))
	defer server.Close()

	p := &tencentDNSProvider{
		dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 2, ZoneName: "example.com"}, httpClient: server.Client()},
		secretID:        "sid",
		secretKey:       "skey",
		endpoint:        server.URL,
	}

	listed, err := p.ListRecords(context.Background())
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListRecords=%#v err=%v", listed, err)
	}
	byLine := map[string]model.DNSRecord{}
	for _, rec := range listed {
		byLine[rec.Line] = rec
	}
	if byLine["默认"].LineID != "0" || byLine["电信"].LineID != "10=0" {
		t.Fatalf("unexpected listed lines: %#v", byLine)
	}

	// Create on named line 联通 (no RecordLineId sent)
	created, err := p.UpsertRecord(context.Background(), model.DNSRecord{Type: "A", Name: "edge.example.com", Content: "203.0.113.2", Line: "联通", TTL: 600})
	if err != nil || created.ID == "" || created.Line != "联通" {
		t.Fatalf("create 联通=%#v err=%v", created, err)
	}
	if lastCreatePayload["RecordLine"] != "联通" || lastCreatePayload["RecordLineId"] != nil {
		t.Fatalf("unexpected create payload for 联通: %+v", lastCreatePayload)
	}

	// Create on colliding sub-line LineId 10=0-1 -> RecordLine="默认", RecordLineId="10=0-1"
	subCreated, err := p.UpsertRecord(context.Background(), model.DNSRecord{Type: "A", Name: "sub.example.com", Content: "203.0.113.5", Line: "10=0-1", TTL: 600})
	if err != nil || subCreated.ID == "" || subCreated.Line != "10=0-1" {
		t.Fatalf("create 10=0-1=%#v err=%v", subCreated, err)
	}
	if lastCreatePayload["RecordLine"] != "默认" || lastCreatePayload["RecordLineId"] != "10=0-1" {
		t.Fatalf("unexpected create payload for 10=0-1: %+v", lastCreatePayload)
	}

	// Update omitting Line on colliding sub-line preserves RecordLineId via DescribeRecord
	subUpdated, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: subCreated.ID, Type: "A", Name: "sub.example.com", Content: "203.0.113.55", TTL: 300})
	if err != nil || describeCalls != 1 || subUpdated.ID != subCreated.ID {
		t.Fatalf("preserve sub-line=%#v describeCalls=%d err=%v", subUpdated, describeCalls, err)
	}
	if lastModifyPayload["RecordLine"] != "广东" || lastModifyPayload["RecordLineId"] != "10=0-1" {
		t.Fatalf("modify payload did not preserve RecordLineId: %+v", lastModifyPayload)
	}

	// Switch 联通 -> 移动 in-place keeping same RecordId
	switched, err := p.UpsertRecord(context.Background(), model.DNSRecord{ID: created.ID, Type: "A", Name: "edge.example.com", Content: "203.0.113.33", Line: "移动", TTL: 600})
	if err != nil || switched.ID != created.ID || switched.Line != "移动" {
		t.Fatalf("switch line=%#v err=%v", switched, err)
	}
	if lastModifyPayload["RecordLine"] != "移动" || lastModifyPayload["RecordLineId"] != nil {
		t.Fatalf("unexpected switch payload: %+v", lastModifyPayload)
	}

	// Live line discovery: Useful=false filtered out, colliding sub-line names fall back to LineId, categories preserved
	linesRes, err := p.ListLines(context.Background())
	if err != nil || !linesRes.Supported || linesRes.Source != "live" {
		t.Fatalf("ListLines=%+v err=%v", linesRes, err)
	}
	optByID := map[string]model.DNSLineOption{}
	for _, opt := range linesRes.Lines {
		optByID[opt.ID] = opt
	}
	if _, forbidden := optByID["企业专享省"]; forbidden {
		t.Fatal("Useful=false line must be excluded")
	}
	if _, forbiddenID := optByID["10=0-9"]; forbiddenID {
		t.Fatal("Useful=false line ID must be excluded")
	}
	if optByID["10=0-1"].Name != "广东" || optByID["10=0-1"].ParentID != "电信" || optByID["10=0-1"].Category != "isp" {
		t.Fatalf("colliding sub-line 10=0-1=%+v", optByID["10=0-1"])
	}
	if optByID["10=1-1"].Name != "广东" || optByID["10=1-1"].ParentID != "联通" || optByID["10=1-1"].Category != "isp" {
		t.Fatalf("colliding sub-line 10=1-1=%+v", optByID["10=1-1"])
	}
	if optByID["办公室出口"].Category != "custom" {
		t.Fatalf("custom line=%+v", optByID["办公室出口"])
	}
	if optByID["华南双线"].Category != "group" {
		t.Fatalf("group line=%+v", optByID["华南双线"])
	}
	if optByID["百度"].Category != "other" {
		t.Fatalf("search line=%+v", optByID["百度"])
	}

	// Fallback to presets on API error
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"Error": map[string]any{"Code": "AuthFailure", "Message": "denied"}}})
	}))
	defer errServer.Close()
	pErr := &tencentDNSProvider{
		dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 2, ZoneName: "example.com"}, httpClient: errServer.Client()},
		secretID:        "sid",
		secretKey:       "skey",
		endpoint:        errServer.URL,
	}
	fallbackRes, err := pErr.ListLines(context.Background())
	if err != nil || fallbackRes.Source != "preset" || fallbackRes.Warning == "" || len(fallbackRes.Lines) != len(tencentDNSPresetLineList) {
		t.Fatalf("fallback=%+v err=%v", fallbackRes, err)
	}
}

func TestAliDNSAndTencentDNSProbeDDNSInboundIsolationAndMCP(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")

	// Mock AliDNS backend
	type aliRec struct {
		RecordId string `json:"RecordId"`
		RR       string `json:"RR"`
		Type     string `json:"Type"`
		Value    string `json:"Value"`
		Line     string `json:"Line"`
		TTL      int    `json:"TTL"`
		Status   string `json:"Status"`
		Remark   string `json:"Remark"`
	}
	var aliMu sync.Mutex
	aliStore := map[string]aliRec{}
	aliNext := 1
	aliLineCalls := map[string]int{}
	aliAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aliMu.Lock()
		defer aliMu.Unlock()
		q := r.URL.Query()
		switch q.Get("Action") {
		case "DescribeSupportLines":
			domain := q.Get("DomainName")
			aliLineCalls[domain]++
			lines := []map[string]any{
				{"LineCode": "default", "LineDisplayName": "默认"},
				{"LineCode": "telecom", "LineDisplayName": "中国电信", "FatherCode": "isp"},
				{"LineCode": "unicom", "LineDisplayName": "中国联通", "FatherCode": "isp"},
				{"LineCode": "mobile", "LineDisplayName": "中国移动", "FatherCode": "isp"},
			}
			if domain == "ali2.example" {
				lines = append(lines, map[string]any{"LineCode": "cn_telecom_gd", "LineDisplayName": "广东电信", "FatherCode": "telecom"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordLines": map[string]any{"RecordLine": lines}})
		case "DescribeCustomLines":
			_ = json.NewEncoder(w).Encode(map[string]any{"TotalItems": 0, "TotalPages": 0, "CustomLines": []any{}})
		case "DescribeDomainRecords":
			out := make([]aliRec, 0, len(aliStore))
			for _, rec := range aliStore {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"TotalCount": len(out), "DomainRecords": map[string]any{"Record": out}})
		case "DescribeDomainRecordInfo":
			_ = json.NewEncoder(w).Encode(aliStore[q.Get("RecordId")])
		case "AddDomainRecord":
			id := fmt.Sprintf("ali-r-%d", aliNext)
			aliNext++
			ttl, _ := strconv.Atoi(q.Get("TTL"))
			aliStore[id] = aliRec{RecordId: id, RR: q.Get("RR"), Type: q.Get("Type"), Value: q.Get("Value"), Line: q.Get("Line"), TTL: ttl, Status: "ENABLE"}
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": id})
		case "UpdateDomainRecord":
			id := q.Get("RecordId")
			rec := aliStore[id]
			ttl, _ := strconv.Atoi(q.Get("TTL"))
			rec.RR, rec.Type, rec.Value, rec.Line, rec.TTL = q.Get("RR"), q.Get("Type"), q.Get("Value"), q.Get("Line"), ttl
			aliStore[id] = rec
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": id})
		case "UpdateDomainRecordRemark":
			id := q.Get("RecordId")
			if rec, ok := aliStore[id]; ok {
				rec.Remark = q.Get("Remark")
				aliStore[id] = rec
			}
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case "DeleteDomainRecord":
			delete(aliStore, q.Get("RecordId"))
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": "BadAction", "Message": q.Get("Action")})
		}
	}))
	defer aliAPI.Close()

	// Mock Tencent DNSPod backend
	type podRec struct {
		RecordId int64  `json:"RecordId"`
		Name     string `json:"Name"`
		Type     string `json:"Type"`
		Value    string `json:"Value"`
		Line     string `json:"Line"`
		LineId   string `json:"LineId"`
		TTL      int    `json:"TTL"`
		Status   string `json:"Status"`
		Remark   string `json:"Remark"`
	}
	var podMu sync.Mutex
	podStore := map[int64]podRec{}
	podNext := int64(100)
	podLineCalls := 0
	podModifyCalls := 0
	podAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		podMu.Lock()
		defer podMu.Unlock()
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		switch r.Header.Get("X-TC-Action") {
		case "DescribeRecordLineCategoryList":
			podLineCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"LineList": []tencentDNSLineItem{
						{LineName: "默认", LineID: "0", Useful: boolPtr(true)},
						{LineName: "电信", LineID: "10=0", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
							{LineName: "广东", LineID: "10=0-1", Useful: boolPtr(true)},
						}},
						{LineName: "联通", LineID: "10=1", Useful: boolPtr(true), SubGroup: []tencentDNSLineItem{
							{LineName: "广东", LineID: "10=1-1", Useful: boolPtr(true)},
						}},
						{LineName: "移动", LineID: "10=3", Useful: boolPtr(true)},
					},
					"RequestId": "req",
				},
			})
		case "DescribeRecordList":
			out := make([]podRec, 0, len(podStore))
			for _, rec := range podStore {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordCountInfo": map[string]any{"TotalCount": len(out)},
					"RecordList":      out,
					"RequestId":       "req",
				},
			})
		case "DescribeRecord":
			id := int64(intValueAny(payload["RecordId"]))
			rec := podStore[id]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordInfo": map[string]any{"RecordLine": rec.Line, "RecordLineId": rec.LineId},
					"RequestId":  "req",
				},
			})
		case "CreateRecord":
			id := podNext
			podNext++
			line := testMapString(payload, "RecordLine")
			lineID := testMapString(payload, "RecordLineId")
			switch {
			case lineID == "10=0-1":
				line = "广东"
			case line == "默认":
				lineID = "0"
			case line == "电信":
				lineID = "10=0"
			case line == "联通":
				lineID = "10=1"
			case line == "移动":
				lineID = "10=3"
			}
			podStore[id] = podRec{
				RecordId: id,
				Name:     testMapString(payload, "SubDomain"),
				Type:     testMapString(payload, "RecordType"),
				Value:    testMapString(payload, "Value"),
				Line:     line,
				LineId:   lineID,
				TTL:      intValueAny(payload["TTL"]),
				Status:   "ENABLE",
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": id, "RequestId": "req"}})
		case "ModifyRecord":
			podModifyCalls++
			id := int64(intValueAny(payload["RecordId"]))
			rec := podStore[id]
			line := testMapString(payload, "RecordLine")
			lineID := testMapString(payload, "RecordLineId")
			if lineID == "10=0-1" {
				line = "广东"
			} else if lineID == "" {
				switch line {
				case "默认":
					lineID = "0"
				case "电信":
					lineID = "10=0"
				case "联通":
					lineID = "10=1"
				case "移动":
					lineID = "10=3"
				}
			}
			rec.Name, rec.Type, rec.Value, rec.Line, rec.LineId, rec.TTL = testMapString(payload, "SubDomain"), testMapString(payload, "RecordType"), testMapString(payload, "Value"), line, lineID, intValueAny(payload["TTL"])
			podStore[id] = rec
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": id, "RequestId": "req"}})
		case "ModifyRecordRemark":
			id := int64(intValueAny(payload["RecordId"]))
			if rec, ok := podStore[id]; ok {
				rec.Remark = stringValueAny(payload["Remark"])
				podStore[id] = rec
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req"}})
		case "DeleteRecord":
			delete(podStore, int64(intValueAny(payload["RecordId"])))
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req"}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req"}})
		}
	}))
	defer podAPI.Close()

	srv.dnsEndpoints.aliDNS = aliAPI.URL
	srv.dnsEndpoints.tencentDNS = podAPI.URL

	admin := &model.User{Username: "root", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "44444444-4444-4444-8444-444444444444", ProxyPassword: "unused"}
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
	encAli, err := security.EncryptSecret("test-secret", "dns-credential", `{"access_key_id":"ak","access_key_secret":"sk"}`)
	if err != nil {
		t.Fatal(err)
	}
	aliCred := &model.DNSCredential{
		Name:            "alidns",
		Provider:        model.DNSProviderAliDNS,
		Enabled:         true,
		VerifiedAt:      &verified,
		ConfigEncrypted: encAli,
		Zones: []model.DNSCredentialZone{
			{ZoneName: "ali.example"},
			{ZoneName: "ali2.example"},
		},
	}
	if err := db.CreateDNSCredential(ctx, aliCred); err != nil {
		t.Fatal(err)
	}

	encPod, err := security.EncryptSecret("test-secret", "dns-credential", `{"secret_id":"sid","secret_key":"skey"}`)
	if err != nil {
		t.Fatal(err)
	}
	podCred := &model.DNSCredential{
		Name:            "dnspod",
		Provider:        model.DNSProviderTencentDNS,
		Enabled:         true,
		VerifiedAt:      &verified,
		ConfigEncrypted: encPod,
		Zones:           []model.DNSCredentialZone{{ZoneName: "pod.example"}},
	}
	if err := db.CreateDNSCredential(ctx, podCred); err != nil {
		t.Fatal(err)
	}

	esaCred := &model.DNSCredential{
		Name:            "esa",
		Provider:        model.DNSProviderTencentESA,
		Enabled:         true,
		VerifiedAt:      &verified,
		ConfigEncrypted: encPod,
		Zones:           []model.DNSCredentialZone{{ZoneName: "esa.example", ProviderZoneID: "zone-esa"}},
	}
	if err := db.CreateDNSCredential(ctx, esaCred); err != nil {
		t.Fatal(err)
	}

	// 1. MCP & REST dns_lines.list: per-domain cache on AliDNS, live DNSPod, unsupported ESA
	ali1Raw, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d}`, aliCred.Zones[0].ID)))
	if err != nil {
		t.Fatalf("alidns zone 1 dns_lines.list err=%v", err)
	}
	ali1Res := ali1Raw.(dnsLineListResult)
	if !ali1Res.Supported || ali1Res.Source != "live" || aliLineCalls["ali.example"] != 1 {
		t.Fatalf("ali1=%+v calls=%+v", ali1Res, aliLineCalls)
	}
	// Query second zone via dns_credential_id + domain parameter (must hit ali2.example, not ali.example cache)
	ali2Raw, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_credential_id":%d,"domain":"edge.ali2.example"}`, aliCred.ID)))
	if err != nil {
		t.Fatalf("alidns domain 2 dns_lines.list err=%v", err)
	}
	ali2Res := ali2Raw.(dnsLineListResult)
	hasGD := false
	for _, opt := range ali2Res.Lines {
		if opt.ID == "cn_telecom_gd" {
			hasGD = true
		}
	}
	if !hasGD || aliLineCalls["ali2.example"] != 1 {
		t.Fatalf("ali2 did not resolve per-domain lines: %+v calls=%+v", ali2Res, aliLineCalls)
	}
	// Cached hit on REST GET /api/v1/dns-lines?dns_credential_id=...&domain=...
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/dns-lines?dns_credential_id=%d&domain=edge.ali2.example", aliCred.ID), nil)
	srv.dnsLines(rec, req)
	if rec.Code != http.StatusOK || aliLineCalls["ali2.example"] != 1 {
		t.Fatalf("expected cached REST hit, status=%d calls=%+v", rec.Code, aliLineCalls)
	}
	// Invalidate cache clears both zones for aliCred
	srv.invalidateDNSLineCache(aliCred.ID)
	if _, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d}`, aliCred.Zones[0].ID))); err != nil {
		t.Fatal(err)
	}
	if aliLineCalls["ali.example"] != 2 {
		t.Fatalf("cache invalidation did not clear ali.example: %+v", aliLineCalls)
	}

	podLinesRaw, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d}`, podCred.Zones[0].ID)))
	if err != nil {
		t.Fatalf("dnspod dns_lines.list err=%v", err)
	}
	if podRes := podLinesRaw.(dnsLineListResult); !podRes.Supported || podRes.Source != "live" || podLineCalls != 1 {
		t.Fatalf("dnspod lines=%+v calls=%d", podRes, podLineCalls)
	}

	esaLinesRaw, err := srv.queryManagementCapability(ctx, principal, "dns_lines.list", json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d}`, esaCred.Zones[0].ID)))
	if err != nil {
		t.Fatal(err)
	}
	if esaRes := esaLinesRaw.(dnsLineListResult); esaRes.Supported || esaRes.Source != "unsupported" {
		t.Fatalf("esa lines=%+v", esaRes)
	}

	// 2. Validation & MCP dns_records.create / update
	if _, err := srv.dnsRecordAutomationValidate(ctx, principal, json.RawMessage(fmt.Sprintf(`{"record":{"dns_zone_id":%d,"type":"A","name":"a.esa.example","content":"1.1.1.1","line":"电信"}}`, esaCred.Zones[0].ID)), "dns_records.create"); err == nil {
		t.Fatal("Tencent ESA accepted DNS line")
	}
	if _, err := srv.dnsRecordAutomationValidate(ctx, principal, json.RawMessage(fmt.Sprintf(`{"record":{"dns_zone_id":%d,"type":"A","name":"a.ali.example","content":"1.1.1.1","line":"电信"}}`, aliCred.Zones[0].ID)), "dns_records.create"); err == nil {
		t.Fatal("AliDNS accepted non-ASCII Chinese line name")
	}
	aliCreateRes, err := srv.applyDNSRecordOperation(ctx, principal, json.RawMessage(fmt.Sprintf(`{"record":{"dns_zone_id":%d,"type":"A","name":"manual.ali.example","content":"192.0.2.10","line":"telecom","comment":"电信"}}`, aliCred.Zones[0].ID)), "dns_records.create")
	if err != nil {
		t.Fatalf("alidns create err=%v", err)
	}
	aliRecView := aliCreateRes.(map[string]any)["dns_record"].(map[string]any)
	aliRecID := aliRecView["id"].(string)
	aliUpdateRes, err := srv.applyDNSRecordOperation(ctx, principal, json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d,"record_id":%q,"changes":{"dns_zone_id":%d,"type":"A","name":"manual.ali.example","content":"192.0.2.10","line":"mobile","comment":"移动"}}`, aliCred.Zones[0].ID, aliRecID, aliCred.Zones[0].ID)), "dns_records.update")
	if err != nil {
		t.Fatalf("alidns update err=%v", err)
	}
	if got := aliUpdateRes.(map[string]any)["dns_record"].(map[string]any); got["id"] != aliRecID || got["line"] != "mobile" {
		t.Fatalf("alidns updated=%+v", got)
	}

	podCreateRes, err := srv.applyDNSRecordOperation(ctx, principal, json.RawMessage(fmt.Sprintf(`{"record":{"dns_zone_id":%d,"type":"A","name":"manual.pod.example","content":"192.0.2.20","line":"电信","comment":"电信"}}`, podCred.Zones[0].ID)), "dns_records.create")
	if err != nil {
		t.Fatalf("dnspod create err=%v", err)
	}
	podRecView := podCreateRes.(map[string]any)["dns_record"].(map[string]any)
	podRecID := podRecView["id"].(string)
	podUpdateRes, err := srv.applyDNSRecordOperation(ctx, principal, json.RawMessage(fmt.Sprintf(`{"dns_zone_id":%d,"record_id":%q,"changes":{"dns_zone_id":%d,"type":"A","name":"manual.pod.example","content":"192.0.2.20","line":"移动","comment":"移动"}}`, podCred.Zones[0].ID, podRecID, podCred.Zones[0].ID)), "dns_records.update")
	if err != nil {
		t.Fatalf("dnspod update err=%v", err)
	}
	if got := podUpdateRes.(map[string]any)["dns_record"].(map[string]any); got["id"] != podRecID || got["line"] != "移动" {
		t.Fatalf("dnspod updated=%+v", got)
	}

	// 3. AliDNS ProbeDDNS multi-carrier + inbound default isolation + delete protection
	aliDX := model.ProbeDDNSRecord{ServerID: srvA.ID, Name: "阿里电信", DNSCredentialID: &aliCred.ID, Domain: "edge.ali.example", Line: "telecom", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	aliLT := model.ProbeDDNSRecord{ServerID: srvB.ID, Name: "阿里联通", DNSCredentialID: &aliCred.ID, Domain: "edge.ali.example", Line: "unicom", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err := db.SaveProbeDDNS(ctx, *srvA, &aliDX); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveProbeDDNS(ctx, *srvB, &aliLT); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncProbeDDNS(ctx, aliDX); err != nil {
		t.Fatalf("sync aliDX: %v", err)
	}
	if err := srv.syncProbeDDNS(ctx, aliLT); err != nil {
		t.Fatalf("sync aliLT: %v", err)
	}
	// Switch aliDX line telecom -> mobile
	aliDX, _ = db.GetProbeDDNS(ctx, aliDX.ID)
	aliDX.Line = "mobile"
	if err := db.SaveProbeDDNS(ctx, *srvA, &aliDX); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncProbeDDNS(ctx, aliDX); err != nil {
		t.Fatalf("sync aliDX moved: %v", err)
	}
	aliInbound := &model.Inbound{ServerID: srvA.ID, Name: "ali-dual", Protocol: model.ProtocolSS, ListenIP: "::", Port: 10011, EntryIPMode: model.EntryIPModeAuto, DNSSyncEnabled: true, DNSCredentialID: &aliCred.ID, DNSDomain: "edge.ali.example", DNSRecordTypes: "both", ConfigJSON: `{"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng=="}`, Enabled: true}
	if err := db.CreateInbound(ctx, aliInbound); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.syncDNSInbounds(ctx, []model.Server{*srvA, *srvB}, []model.Inbound{*aliInbound}); err != nil {
		t.Fatalf("ali syncDNSInbounds: %v", err)
	}
	aliLines := map[string]int{}
	aliMu.Lock()
	for _, item := range aliStore {
		if item.RR == "edge" {
			aliLines[item.Line+":"+item.Type]++
		}
	}
	aliMu.Unlock()
	for _, key := range []string{"mobile:A", "unicom:A", "default:A", "default:AAAA"} {
		if aliLines[key] != 1 {
			t.Fatalf("ali missing %s in %+v", key, aliLines)
		}
	}
	if aliLines["telecom:A"] != 0 {
		t.Fatalf("ali old telecom record remained: %+v", aliLines)
	}
	if err := srv.deleteDNSInboundRecords(ctx, *aliInbound); err != nil {
		t.Fatalf("ali deleteDNSInboundRecords: %v", err)
	}
	aliLinesAfter := map[string]int{}
	aliMu.Lock()
	for _, item := range aliStore {
		if item.RR == "edge" {
			aliLinesAfter[item.Line+":"+item.Type]++
		}
	}
	aliMu.Unlock()
	if aliLinesAfter["default:A"] != 0 || aliLinesAfter["default:AAAA"] != 0 || aliLinesAfter["mobile:A"] != 1 || aliLinesAfter["unicom:A"] != 1 {
		t.Fatalf("ali inbound delete touched carrier lines: %+v", aliLinesAfter)
	}

	// 4. Tencent DNSPod ProbeDDNS multi-carrier (including colliding LineId 10=0-1 without thrash) + default alias "0" + inbound isolation
	esaBad := model.ProbeDDNSRecord{ServerID: srvA.ID, Name: "bad-esa", DNSCredentialID: &esaCred.ID, Domain: "edge.esa.example", Line: "电信", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err := srv.prepareProbeDDNS(ctx, *srvA, &esaBad); err == nil {
		t.Fatal("Tencent ESA ProbeDDNS accepted line")
	}
	podDefaultZero := model.ProbeDDNSRecord{ServerID: srvA.ID, Name: "默认零", DNSCredentialID: &podCred.ID, Domain: "zero.pod.example", Line: "0", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err := srv.prepareProbeDDNS(ctx, *srvA, &podDefaultZero); err != nil || podDefaultZero.Line != "" {
		t.Fatalf("DNSPod line '0' did not normalize to empty: line=%q err=%v", podDefaultZero.Line, err)
	}

	podDX := model.ProbeDDNSRecord{ServerID: srvA.ID, Name: "腾讯电信", DNSCredentialID: &podCred.ID, Domain: "edge.pod.example", Line: "电信", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	podGD := model.ProbeDDNSRecord{ServerID: srvB.ID, Name: "腾讯广东电信", DNSCredentialID: &podCred.ID, Domain: "edge.pod.example", Line: "10=0-1", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err := db.SaveProbeDDNS(ctx, *srvA, &podDX); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveProbeDDNS(ctx, *srvB, &podGD); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncProbeDDNS(ctx, podDX); err != nil {
		t.Fatalf("sync podDX: %v", err)
	}
	if err := srv.syncProbeDDNS(ctx, podGD); err != nil {
		t.Fatalf("sync podGD: %v", err)
	}
	// Second sync on colliding LineId 10=0-1 must match via LineID and NOT invoke ModifyRecord
	podMu.Lock()
	modifiesBefore := podModifyCalls
	podMu.Unlock()
	if err := srv.syncProbeDDNS(ctx, podGD); err != nil {
		t.Fatalf("second sync podGD: %v", err)
	}
	podMu.Lock()
	modifiesAfter := podModifyCalls
	podMu.Unlock()
	if modifiesAfter != modifiesBefore {
		t.Fatalf("colliding DNSPod LineId 10=0-1 thrashed ModifyRecord (%d -> %d)", modifiesBefore, modifiesAfter)
	}

	// Switch podDX from 电信 -> 联通
	podDX, _ = db.GetProbeDDNS(ctx, podDX.ID)
	podDX.Line = "联通"
	if err := db.SaveProbeDDNS(ctx, *srvA, &podDX); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncProbeDDNS(ctx, podDX); err != nil {
		t.Fatalf("sync podDX moved: %v", err)
	}

	podInbound := &model.Inbound{ServerID: srvA.ID, Name: "pod-dual", Protocol: model.ProtocolSS, ListenIP: "::", Port: 10012, EntryIPMode: model.EntryIPModeAuto, DNSSyncEnabled: true, DNSCredentialID: &podCred.ID, DNSDomain: "edge.pod.example", DNSRecordTypes: "both", ConfigJSON: `{"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng=="}`, Enabled: true}
	if err := db.CreateInbound(ctx, podInbound); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.syncDNSInbounds(ctx, []model.Server{*srvA, *srvB}, []model.Inbound{*podInbound}); err != nil {
		t.Fatalf("pod syncDNSInbounds: %v", err)
	}
	podLines := map[string]int{}
	podMu.Lock()
	for _, item := range podStore {
		if item.Name == "edge" {
			podLines[item.LineId+":"+item.Type]++
		}
	}
	podMu.Unlock()
	for _, key := range []string{"10=1:A", "10=0-1:A", "0:A", "0:AAAA"} {
		if podLines[key] != 1 {
			t.Fatalf("pod missing %s in %+v", key, podLines)
		}
	}
	if podLines["10=0:A"] != 0 {
		t.Fatalf("pod old 电信 record remained: %+v", podLines)
	}

	// Delete inbound DNS: must only delete 默认 (0) records and leave 联通 (10=1) and 广东电信 (10=0-1) intact
	if err := srv.deleteDNSInboundRecords(ctx, *podInbound); err != nil {
		t.Fatalf("pod deleteDNSInboundRecords: %v", err)
	}
	podLinesAfter := map[string]int{}
	podMu.Lock()
	for _, item := range podStore {
		if item.Name == "edge" {
			podLinesAfter[item.LineId+":"+item.Type]++
		}
	}
	podMu.Unlock()
	if podLinesAfter["0:A"] != 0 || podLinesAfter["0:AAAA"] != 0 || podLinesAfter["10=1:A"] != 1 || podLinesAfter["10=0-1:A"] != 1 {
		t.Fatalf("pod inbound delete touched carrier lines: %+v", podLinesAfter)
	}

	// 5. ACME DNS-01 creates on default line even when a carrier TXT exists, and cleanup leaves carrier TXT intact
	aliClient, err := srv.dnsProviderClient(credentialForDNSZone(*aliCred, aliCred.Zones[0]))
	if err != nil {
		t.Fatal(err)
	}
	aliMu.Lock()
	aliStore["ali-carrier-txt"] = aliRec{RecordId: "ali-carrier-txt", RR: "_acme-challenge", Type: "TXT", Value: "tok-1", Line: "telecom", TTL: 60, Status: "ENABLE"}
	aliMu.Unlock()
	cleanupAli, err := createACMEDNSRecord(ctx, aliClient, model.DNSRecord{Type: "TXT", Name: "_acme-challenge.ali.example", Content: "tok-1", TTL: 60})
	if err != nil || cleanupAli == nil {
		t.Fatalf("ali ACME create=%v cleanup=%v", err, cleanupAli != nil)
	}
	// Duplicate on default line is a no-op
	dupAli, err := createACMEDNSRecord(ctx, aliClient, model.DNSRecord{Type: "TXT", Name: "_acme-challenge.ali.example", Content: "tok-1", TTL: 60})
	if err != nil || dupAli != nil {
		t.Fatalf("ali ACME duplicate check failed: cleanup=%v err=%v", dupAli != nil, err)
	}
	if err := cleanupAli(ctx); err != nil {
		t.Fatalf("ali ACME cleanup: %v", err)
	}
	aliMu.Lock()
	_, aliCarrierStillThere := aliStore["ali-carrier-txt"]
	aliMu.Unlock()
	if !aliCarrierStillThere {
		t.Fatal("ali ACME cleanup deleted carrier TXT record")
	}

	podClient, err := srv.dnsProviderClient(credentialForDNSZone(*podCred, podCred.Zones[0]))
	if err != nil {
		t.Fatal(err)
	}
	podMu.Lock()
	podStore[999] = podRec{RecordId: 999, Name: "_acme-challenge", Type: "TXT", Value: "tok-2", Line: "电信", LineId: "10=0", TTL: 600, Status: "ENABLE"}
	podMu.Unlock()
	cleanupPod, err := createACMEDNSRecord(ctx, podClient, model.DNSRecord{Type: "TXT", Name: "_acme-challenge.pod.example", Content: "tok-2", TTL: 60})
	if err != nil || cleanupPod == nil {
		t.Fatalf("pod ACME create=%v cleanup=%v", err, cleanupPod != nil)
	}
	dupPod, err := createACMEDNSRecord(ctx, podClient, model.DNSRecord{Type: "TXT", Name: "_acme-challenge.pod.example", Content: "tok-2", TTL: 60})
	if err != nil || dupPod != nil {
		t.Fatalf("pod ACME duplicate check failed: cleanup=%v err=%v", dupPod != nil, err)
	}
	if err := cleanupPod(ctx); err != nil {
		t.Fatalf("pod ACME cleanup: %v", err)
	}
	podMu.Lock()
	_, podCarrierStillThere := podStore[999]
	podMu.Unlock()
	if !podCarrierStillThere {
		t.Fatal("pod ACME cleanup deleted carrier TXT record")
	}
}
