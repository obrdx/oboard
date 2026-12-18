package controller

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

var huaweiDNSRegions = []struct{ id, name string }{
	{"cn-north-4", "华北-北京四"},
	{"ap-southeast-3", "亚太-新加坡"},
	{"ae-ad-1", "中东-阿布扎比-OP5"},
	{"af-north-1", "非洲-开罗"},
	{"af-south-1", "非洲-约翰内斯堡"},
	{"ap-southeast-1", "中国-香港"},
	{"ap-southeast-2", "亚太-曼谷"},
	{"ap-southeast-4", "亚太-雅加达"},
	{"ap-southeast-5", "亚太-马尼拉"},
	{"cn-east-2", "华东-上海二"},
	{"cn-east-3", "华东-上海一"},
}

var huaweiDNSPresetLineList = []model.DNSLineOption{
	{ID: model.HuaweiDNSDefaultLine, Name: "全网默认", Category: "default"},
	{ID: "Dianxin", Name: "电信", Category: "isp"},
	{ID: "Liantong", Name: "联通", Category: "isp"},
	{ID: "Yidong", Name: "移动", Category: "isp"},
	{ID: "Jiaoyuwang", Name: "教育网", Category: "isp"},
	{ID: "Tietong", Name: "铁通", Category: "isp"},
	{ID: "Pengboshi", Name: "鹏博士", Category: "isp"},
	{ID: "CN", Name: "中国大陆", Category: "region"},
	{ID: "Abroad", Name: "境外", Category: "region"},
}

var huaweiDNSISPRoots = map[string]bool{
	"ISP":        true,
	"Dianxin":    true,
	"Liantong":   true,
	"Yidong":     true,
	"Jiaoyuwang": true,
	"Tietong":    true,
	"Pengboshi":  true,
	"Guangdian":  true,
	"Changcheng": true,
	"Youxian":    true,
	"DrPeng":     true,
}

var huaweiDNSRegionRoots = map[string]bool{
	"CN":               true,
	"Abroad":           true,
	"Region":           true,
	"Continent":        true,
	"Country":          true,
	"Area":             true,
	"Overseas":         true,
	"chinese_mainland": true,
}

type dnsLineListResult struct {
	Provider  string                `json:"provider"`
	Supported bool                  `json:"supported"`
	Source    string                `json:"source"`
	Warning   string                `json:"warning,omitempty"`
	Lines     []model.DNSLineOption `json:"lines"`
}

type dnsLineProvider interface {
	ListLines(context.Context) (dnsLineListResult, error)
}

type huaweiSystemLine struct {
	ID       string `json:"id"`
	FatherID string `json:"father_id"`
	Name     string `json:"name"`
}

type huaweiCustomLine struct {
	LineID string `json:"line_id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type huaweiLineGroup struct {
	LineID string `json:"line_id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

func huaweiDNSPresetLines() []model.DNSLineOption {
	out := make([]model.DNSLineOption, len(huaweiDNSPresetLineList))
	copy(out, huaweiDNSPresetLineList)
	return out
}

func normalizeHuaweiDNSLine(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return model.HuaweiDNSDefaultLine
	}
	return line
}

func classifyHuaweiSystemLine(id, fatherID string, parentMap map[string]string) string {
	if id == model.HuaweiDNSDefaultLine {
		return "default"
	}
	for _, prefix := range []string{"Dianxin_", "Liantong_", "Yidong_", "Jiaoyuwang_", "Tietong_", "Pengboshi_", "Guangdian_", "Changcheng_"} {
		if strings.HasPrefix(id, prefix) {
			return "isp"
		}
	}
	current := id
	for depth := 0; depth < 8 && current != ""; depth++ {
		if huaweiDNSISPRoots[current] {
			return "isp"
		}
		if huaweiDNSRegionRoots[current] {
			return "region"
		}
		if depth == 0 && fatherID != "" {
			current = fatherID
			continue
		}
		next, ok := parentMap[current]
		if !ok || next == current {
			break
		}
		current = next
	}
	if strings.HasPrefix(id, "Search_") {
		return "other"
	}
	return "region"
}

func mergeHuaweiDNSLines(systemLines []huaweiSystemLine, customLines []huaweiCustomLine, lineGroups []huaweiLineGroup) []model.DNSLineOption {
	out := huaweiDNSPresetLines()
	indexByID := make(map[string]int, len(out)+len(systemLines)+len(customLines)+len(lineGroups))
	for i, item := range out {
		indexByID[item.ID] = i
	}
	parentMap := make(map[string]string, len(systemLines))
	for _, item := range systemLines {
		id := strings.TrimSpace(item.ID)
		fatherID := strings.TrimSpace(item.FatherID)
		if id != "" && fatherID != "" {
			parentMap[id] = fatherID
		}
	}
	for _, item := range systemLines {
		id := strings.TrimSpace(item.ID)
		if id == "" || !model.ValidASCIIDNSLineID(id) {
			continue
		}
		fatherID := strings.TrimSpace(item.FatherID)
		if !model.ValidASCIIDNSLineID(fatherID) {
			fatherID = ""
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = id
		}
		if idx, exists := indexByID[id]; exists {
			if out[idx].ParentID == "" && fatherID != "" && fatherID != id {
				out[idx].ParentID = fatherID
			}
			continue
		}
		indexByID[id] = len(out)
		out = append(out, model.DNSLineOption{
			ID:       id,
			Name:     name,
			Category: classifyHuaweiSystemLine(id, fatherID, parentMap),
			ParentID: fatherID,
		})
	}
	for _, item := range customLines {
		id := strings.TrimSpace(item.LineID)
		if id == "" || !model.ValidASCIIDNSLineID(id) {
			continue
		}
		if status := strings.TrimSpace(item.Status); status != "" && !strings.EqualFold(status, "ACTIVE") {
			continue
		}
		if _, exists := indexByID[id]; exists {
			continue
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = id
		}
		indexByID[id] = len(out)
		out = append(out, model.DNSLineOption{ID: id, Name: name, Category: "custom"})
	}
	for _, item := range lineGroups {
		id := strings.TrimSpace(item.LineID)
		if id == "" || !model.ValidASCIIDNSLineID(id) {
			continue
		}
		if status := strings.TrimSpace(item.Status); status != "" && !strings.EqualFold(status, "ACTIVE") {
			continue
		}
		if _, exists := indexByID[id]; exists {
			continue
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = id
		}
		indexByID[id] = len(out)
		out = append(out, model.DNSLineOption{ID: id, Name: name, Category: "group"})
	}
	return out
}

func (p *huaweiDNSProvider) ListLines(ctx context.Context) (dnsLineListResult, error) {
	fallback := func(warning string) dnsLineListResult {
		return dnsLineListResult{
			Provider:  string(model.DNSProviderHuaweiCloud),
			Supported: true,
			Source:    "preset",
			Warning:   warning,
			Lines:     huaweiDNSPresetLines(),
		}
	}
	lineCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if _, err := p.zoneID(lineCtx); err != nil {
		if ctx.Err() != nil {
			return dnsLineListResult{}, ctx.Err()
		}
		return fallback("未能连接华为云 DNS，当前仅显示常用预设线路"), nil
	}
	systemLines, err := p.listSystemLines(lineCtx)
	if err != nil {
		if ctx.Err() != nil {
			return dnsLineListResult{}, ctx.Err()
		}
		return fallback("未能读取华为云完整线路列表，当前仅显示常用预设线路"), nil
	}
	if len(systemLines) == 0 {
		return fallback("华为云未返回系统线路列表，当前仅显示常用预设线路"), nil
	}
	customLines, _ := p.listCustomLines(lineCtx)
	lineGroups, _ := p.listLineGroups(lineCtx)
	return dnsLineListResult{
		Provider:  string(model.DNSProviderHuaweiCloud),
		Supported: true,
		Source:    "live",
		Lines:     mergeHuaweiDNSLines(systemLines, customLines, lineGroups),
	}, nil
}

func (p *huaweiDNSProvider) listSystemLines(ctx context.Context) ([]huaweiSystemLine, error) {
	const pageSize = 1000
	var out []huaweiSystemLine
	for page := 0; page < 10; page++ {
		query := url.Values{
			"locale": {"zh-cn"},
			"limit":  {strconv.Itoa(pageSize)},
			"offset": {strconv.Itoa(len(out))},
		}
		var resp struct {
			Lines    []huaweiSystemLine `json:"lines"`
			Metadata struct {
				TotalCount int `json:"total_count"`
			} `json:"metadata"`
		}
		if err := p.dnsRequest(ctx, http.MethodGet, "/v2.1/system-lines?"+query.Encode(), nil, &resp); err != nil {
			return nil, err
		}
		if len(resp.Lines) == 0 {
			break
		}
		out = append(out, resp.Lines...)
		if resp.Metadata.TotalCount > 0 {
			if len(out) >= resp.Metadata.TotalCount {
				break
			}
		} else if len(resp.Lines) < pageSize {
			break
		}
	}
	return out, nil
}

func (p *huaweiDNSProvider) listCustomLines(ctx context.Context) ([]huaweiCustomLine, error) {
	const pageSize = 500
	var out []huaweiCustomLine
	for page := 0; page < 4; page++ {
		query := url.Values{
			"limit":  {strconv.Itoa(pageSize)},
			"offset": {strconv.Itoa(len(out))},
		}
		var resp struct {
			Lines    []huaweiCustomLine `json:"lines"`
			Metadata struct {
				TotalCount int `json:"total_count"`
			} `json:"metadata"`
		}
		if err := p.dnsRequest(ctx, http.MethodGet, "/v2.1/customlines?"+query.Encode(), nil, &resp); err != nil {
			return out, err
		}
		if len(resp.Lines) == 0 {
			break
		}
		out = append(out, resp.Lines...)
		if resp.Metadata.TotalCount > 0 {
			if len(out) >= resp.Metadata.TotalCount {
				break
			}
		} else if len(resp.Lines) < pageSize {
			break
		}
	}
	return out, nil
}

func (p *huaweiDNSProvider) listLineGroups(ctx context.Context) ([]huaweiLineGroup, error) {
	const pageSize = 500
	var out []huaweiLineGroup
	for page := 0; page < 4; page++ {
		query := url.Values{
			"limit":  {strconv.Itoa(pageSize)},
			"offset": {strconv.Itoa(len(out))},
		}
		var resp struct {
			LineGroups []huaweiLineGroup `json:"linegroups"`
			Metadata   struct {
				TotalCount int `json:"total_count"`
			} `json:"metadata"`
		}
		if err := p.dnsRequest(ctx, http.MethodGet, "/v2.1/linegroups?"+query.Encode(), nil, &resp); err != nil {
			return out, err
		}
		if len(resp.LineGroups) == 0 {
			break
		}
		out = append(out, resp.LineGroups...)
		if resp.Metadata.TotalCount > 0 {
			if len(out) >= resp.Metadata.TotalCount {
				break
			}
		} else if len(resp.LineGroups) < pageSize {
			break
		}
	}
	return out, nil
}

func signHuaweiDNSRequest(req *http.Request, payload []byte, ak, sk string, now time.Time) {
	date := now.UTC().Format("20060102T150405Z")
	req.Header.Set("X-Sdk-Date", date)
	segments := strings.Split(req.URL.Path, "/")
	for i := range segments {
		segments[i] = aliPercentEncode(segments[i])
	}
	path := strings.Join(segments, "/")
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	query := req.URL.Query()
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, key := range keys {
		sort.Strings(query[key])
		for _, value := range query[key] {
			pairs = append(pairs, aliPercentEncode(key)+"="+aliPercentEncode(value))
		}
	}
	headers := "host:" + req.URL.Host + "\nx-sdk-date:" + date + "\n"
	signedHeaders := "host;x-sdk-date"
	canonical := strings.Join([]string{req.Method, path, strings.Join(pairs, "&"), headers, signedHeaders, sha256HexBytes(payload)}, "\n")
	toSign := "SDK-HMAC-SHA256\n" + date + "\n" + sha256HexBytes([]byte(canonical))
	signature := hex.EncodeToString(hmacSHA256([]byte(sk), []byte(toSign)))
	req.Header.Set("Authorization", "SDK-HMAC-SHA256 Access="+ak+", SignedHeaders="+signedHeaders+", Signature="+signature)
}
