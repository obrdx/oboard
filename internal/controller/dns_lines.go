package controller

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func validateProviderDNSLine(provider model.DNSProvider, line string) error {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	if !model.DNSProviderSupportsLines(provider) {
		return errors.New("解析线路目前仅支持华为云 DNS、阿里云 DNS 和腾讯云 DNSPod")
	}
	switch provider {
	case model.DNSProviderHuaweiCloud, model.DNSProviderAliDNS:
		if !model.ValidASCIIDNSLineID(line) {
			return errors.New("解析线路标识格式无效")
		}
	case model.DNSProviderTencentDNS:
		if !model.ValidDNSLineID(line) {
			return errors.New("解析线路标识格式无效")
		}
	}
	return nil
}

func dnsPresetLinesForProvider(provider model.DNSProvider) []model.DNSLineOption {
	switch provider {
	case model.DNSProviderHuaweiCloud:
		return huaweiDNSPresetLines()
	case model.DNSProviderAliDNS:
		return aliDNSPresetLines()
	case model.DNSProviderTencentDNS:
		return tencentDNSPresetLines()
	default:
		return []model.DNSLineOption{}
	}
}

// ---- Alibaba Cloud DNS (AliDNS) lines ----

var aliDNSPresetLineList = []model.DNSLineOption{
	{ID: model.AliDNSDefaultLine, Name: "默认", Category: "default"},
	{ID: "telecom", Name: "中国电信", Category: "isp"},
	{ID: "unicom", Name: "中国联通", Category: "isp"},
	{ID: "mobile", Name: "中国移动", Category: "isp"},
	{ID: "edu", Name: "中国教育网", Category: "isp"},
	{ID: "drpeng", Name: "鹏博士", Category: "isp"},
	{ID: "btvn", Name: "广电网", Category: "isp"},
	{ID: "oversea", Name: "境外", Category: "region"},
}

var aliDNSISPRoots = map[string]bool{
	"isp":     true,
	"telecom": true,
	"unicom":  true,
	"mobile":  true,
	"edu":     true,
	"drpeng":  true,
	"btvn":    true,
	"tietong": true,
}

var aliDNSSearchRoots = map[string]bool{
	"search": true,
	"baidu":  true,
	"biying": true,
	"google": true,
	"youdao": true,
	"soso":   true,
	"sogou":  true,
	"qihu":   true,
}

type aliSupportLine struct {
	LineCode        string `json:"LineCode"`
	LineName        string `json:"LineName"`
	LineDisplayName string `json:"LineDisplayName"`
	FatherCode      string `json:"FatherCode"`
}

type aliCustomLine struct {
	Code string `json:"Code"`
	Name string `json:"Name"`
}

func aliDNSPresetLines() []model.DNSLineOption {
	out := make([]model.DNSLineOption, len(aliDNSPresetLineList))
	copy(out, aliDNSPresetLineList)
	return out
}

func classifyAliDNSLine(code, fatherCode string, parentMap map[string]string) string {
	lower := strings.ToLower(code)
	if lower == model.AliDNSDefaultLine {
		return "default"
	}
	for _, prefix := range []string{"cn_telecom_", "cn_unicom_", "cn_mobile_", "cn_edu_", "cn_drpeng_", "cn_btvn_", "cn_tietong_"} {
		if strings.HasPrefix(lower, prefix) {
			return "isp"
		}
	}
	if strings.HasPrefix(lower, "define_") {
		return "custom"
	}
	current := lower
	for depth := 0; depth < 8 && current != ""; depth++ {
		if aliDNSISPRoots[current] {
			return "isp"
		}
		if aliDNSSearchRoots[current] {
			return "other"
		}
		if current == "oversea" || current == "region" || current == "area" || current == "country" || current == "continent" {
			return "region"
		}
		if depth == 0 && fatherCode != "" {
			current = strings.ToLower(fatherCode)
			continue
		}
		next, ok := parentMap[current]
		if !ok || next == current {
			break
		}
		current = next
	}
	return "region"
}

func mergeAliDNSLines(supportLines []aliSupportLine, customLines []aliCustomLine) []model.DNSLineOption {
	presetOrder := make(map[string]int, len(aliDNSPresetLineList))
	presetByID := make(map[string]model.DNSLineOption, len(aliDNSPresetLineList))
	for i, item := range aliDNSPresetLineList {
		presetOrder[item.ID] = i
		presetByID[item.ID] = item
	}
	parentMap := make(map[string]string, len(supportLines))
	for _, item := range supportLines {
		code := strings.TrimSpace(item.LineCode)
		father := strings.TrimSpace(item.FatherCode)
		if code != "" && father != "" {
			parentMap[strings.ToLower(code)] = strings.ToLower(father)
		}
	}
	seen := make(map[string]bool, len(supportLines)+len(customLines)+1)
	out := make([]model.DNSLineOption, 0, len(supportLines)+len(customLines)+1)
	for _, item := range supportLines {
		code := strings.TrimSpace(item.LineCode)
		if code == "" || !model.ValidASCIIDNSLineID(code) || seen[code] {
			continue
		}
		father := strings.TrimSpace(item.FatherCode)
		if !model.ValidASCIIDNSLineID(father) {
			father = ""
		}
		name := strings.TrimSpace(item.LineDisplayName)
		if name == "" {
			name = strings.TrimSpace(item.LineName)
		}
		if name == "" {
			if preset, ok := presetByID[code]; ok {
				name = preset.Name
			} else {
				name = code
			}
		}
		cat := classifyAliDNSLine(code, father, parentMap)
		if preset, ok := presetByID[code]; ok {
			cat = preset.Category
		}
		seen[code] = true
		out = append(out, model.DNSLineOption{
			ID:       code,
			Name:     name,
			Category: cat,
			ParentID: father,
		})
	}
	if !seen[model.AliDNSDefaultLine] {
		seen[model.AliDNSDefaultLine] = true
		out = append([]model.DNSLineOption{{ID: model.AliDNSDefaultLine, Name: "默认", Category: "default"}}, out...)
	}
	for _, item := range customLines {
		code := strings.TrimSpace(item.Code)
		if code == "" || !model.ValidASCIIDNSLineID(code) || seen[code] {
			continue
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = code
		}
		seen[code] = true
		out = append(out, model.DNSLineOption{
			ID:       code,
			Name:     name,
			Category: "custom",
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, oki := presetOrder[out[i].ID]
		rj, okj := presetOrder[out[j].ID]
		if oki && okj {
			return ri < rj
		}
		if oki != okj {
			return oki
		}
		return false
	})
	return out
}

func (p *aliDNSProvider) ListLines(ctx context.Context) (dnsLineListResult, error) {
	fallback := func(warning string) dnsLineListResult {
		return dnsLineListResult{
			Provider:  string(model.DNSProviderAliDNS),
			Supported: true,
			Source:    "preset",
			Warning:   warning,
			Lines:     aliDNSPresetLines(),
		}
	}
	lineCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var supportResp struct {
		RecordLines struct {
			RecordLine []aliSupportLine `json:"RecordLine"`
		} `json:"RecordLines"`
	}
	params := map[string]string{"Lang": "zh"}
	if zone := strings.TrimSpace(p.credential.ZoneName); zone != "" {
		params["DomainName"] = zone
	}
	if err := p.callJSON(lineCtx, "DescribeSupportLines", params, &supportResp); err != nil {
		if ctx.Err() != nil {
			return dnsLineListResult{}, ctx.Err()
		}
		return fallback("未能读取阿里云 DNS 完整线路列表，当前仅显示常用预设线路"), nil
	}
	if len(supportResp.RecordLines.RecordLine) == 0 {
		return fallback("阿里云 DNS 未返回线路列表，当前仅显示常用预设线路"), nil
	}
	customLines, _ := p.listCustomLines(lineCtx)
	return dnsLineListResult{
		Provider:  string(model.DNSProviderAliDNS),
		Supported: true,
		Source:    "live",
		Lines:     mergeAliDNSLines(supportResp.RecordLines.RecordLine, customLines),
	}, nil
}

func (p *aliDNSProvider) listCustomLines(ctx context.Context) ([]aliCustomLine, error) {
	zone := strings.TrimSpace(p.credential.ZoneName)
	if zone == "" {
		return nil, nil
	}
	const pageSize = 100
	var out []aliCustomLine
	for page := 1; page <= 5; page++ {
		var resp struct {
			CustomLines []aliCustomLine `json:"CustomLines"`
			TotalItems  int             `json:"TotalItems"`
			TotalPages  int             `json:"TotalPages"`
		}
		err := p.callJSON(ctx, "DescribeCustomLines", map[string]string{
			"DomainName": zone,
			"Lang":       "zh",
			"PageNumber": strconv.Itoa(page),
			"PageSize":   strconv.Itoa(pageSize),
		}, &resp)
		if err != nil {
			return out, err
		}
		if len(resp.CustomLines) == 0 {
			break
		}
		out = append(out, resp.CustomLines...)
		if resp.TotalPages > 0 && page >= resp.TotalPages {
			break
		}
		if resp.TotalItems > 0 && len(out) >= resp.TotalItems {
			break
		}
		if len(resp.CustomLines) < pageSize {
			break
		}
	}
	return out, nil
}

// ---- Tencent Cloud DNSPod lines ----

var tencentDNSPresetLineList = []model.DNSLineOption{
	{ID: model.TencentDNSDefaultLine, Name: "默认", Category: "default"},
	{ID: "电信", Name: "电信", Category: "isp"},
	{ID: "联通", Name: "联通", Category: "isp"},
	{ID: "移动", Name: "移动", Category: "isp"},
	{ID: "教育网", Name: "教育网", Category: "isp"},
	{ID: "铁通", Name: "铁通", Category: "isp"},
	{ID: "广电网", Name: "广电网", Category: "isp"},
	{ID: "鹏博士", Name: "鹏博士", Category: "isp"},
	{ID: "境外", Name: "境外", Category: "region"},
}

type tencentDNSLineItem struct {
	LineName string               `json:"LineName"`
	LineID   string               `json:"LineId"`
	Useful   *bool                `json:"Useful"`
	SubGroup []tencentDNSLineItem `json:"SubGroup"`
	Lines    []string             `json:"Lines"`
}

func tencentDNSPresetLines() []model.DNSLineOption {
	out := make([]model.DNSLineOption, len(tencentDNSPresetLineList))
	copy(out, tencentDNSPresetLineList)
	return out
}

func isTencentDNSLineID(line string) bool {
	line = strings.TrimSpace(line)
	if line == "0" {
		return true
	}
	prefix, rest, ok := strings.Cut(line, "=")
	if !ok || prefix == "" || rest == "" {
		return false
	}
	for _, r := range prefix {
		if r < '0' || r > '9' {
			return false
		}
	}
	for _, r := range rest {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func normalizeTencentDNSRecordLine(lineName, lineID string) string {
	raw := strings.TrimSpace(lineName)
	if raw == "" {
		raw = strings.TrimSpace(lineID)
	}
	return model.NormalizeDNSLine(model.DNSProviderTencentDNS, raw)
}

func tencentDNSLineParams(line string) (recordLine, recordLineID string) {
	line = model.NormalizeDNSLine(model.DNSProviderTencentDNS, line)
	if line == model.TencentDNSDefaultLine {
		return model.TencentDNSDefaultLine, ""
	}
	if isTencentDNSLineID(line) {
		return model.TencentDNSDefaultLine, line
	}
	return line, ""
}

func classifyTencentDNSLineCategory(name, inherited string, hasLines bool) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == model.TencentDNSDefaultLine {
		return "default"
	}
	if hasLines {
		return "group"
	}
	switch {
	case strings.Contains(trimmed, "自定义分组") || strings.Contains(trimmed, "线路分组"):
		return "group"
	case strings.Contains(trimmed, "自定义"):
		return "custom"
	case strings.Contains(trimmed, "搜索引擎") || strings.Contains(trimmed, "百度") || strings.Contains(trimmed, "谷歌") || strings.Contains(trimmed, "必应") || strings.Contains(trimmed, "搜狗"):
		return "other"
	case trimmed == "运营商" || trimmed == "国内运营商" ||
		strings.Contains(trimmed, "电信") || strings.Contains(trimmed, "联通") || strings.Contains(trimmed, "移动") ||
		strings.Contains(trimmed, "教育") || strings.Contains(trimmed, "铁通") || strings.Contains(trimmed, "广电") ||
		strings.Contains(trimmed, "鹏博士") || strings.Contains(trimmed, "长城宽带"):
		return "isp"
	case trimmed == "境外" || trimmed == "海外" || trimmed == "国内" || trimmed == "大区" || trimmed == "大洲" || trimmed == "省份" || trimmed == "地域" || trimmed == "中国大陆":
		return "region"
	}
	if inherited != "" {
		return inherited
	}
	return "region"
}

func flattenTencentDNSLines(items []tencentDNSLineItem) []model.DNSLineOption {
	presetOrder := make(map[string]int, len(tencentDNSPresetLineList))
	for i, item := range tencentDNSPresetLineList {
		presetOrder[item.ID] = i
	}
	nameCounts := map[string]int{}
	var countNodes func(nodes []tencentDNSLineItem, depth int)
	countNodes = func(nodes []tencentDNSLineItem, depth int) {
		if depth > 8 {
			return
		}
		for _, node := range nodes {
			if node.Useful != nil && !*node.Useful {
				continue
			}
			name := strings.TrimSpace(node.LineName)
			lineID := strings.TrimSpace(node.LineID)
			if name != "" && (lineID != "" || len(node.SubGroup) == 0) {
				nameCounts[name]++
			}
			if len(node.SubGroup) > 0 {
				countNodes(node.SubGroup, depth+1)
			}
		}
	}
	countNodes(items, 0)

	seen := map[string]bool{}
	var out []model.DNSLineOption
	var walk func(nodes []tencentDNSLineItem, inheritedCategory, parentID string, depth int)
	walk = func(nodes []tencentDNSLineItem, inheritedCategory, parentID string, depth int) {
		if depth > 8 {
			return
		}
		for _, node := range nodes {
			if node.Useful != nil && !*node.Useful {
				continue
			}
			name := strings.TrimSpace(node.LineName)
			lineID := strings.TrimSpace(node.LineID)
			cat := classifyTencentDNSLineCategory(name, inheritedCategory, len(node.Lines) > 0)
			nextParent := parentID
			if name != "" && (lineID != "" || len(node.SubGroup) == 0) {
				canonicalID := name
				if name == model.TencentDNSDefaultLine || lineID == "0" {
					canonicalID = model.TencentDNSDefaultLine
					name = model.TencentDNSDefaultLine
					cat = "default"
				} else if nameCounts[name] > 1 && lineID != "" {
					canonicalID = lineID
				}
				if model.ValidDNSLineID(canonicalID) && !seen[canonicalID] {
					seen[canonicalID] = true
					out = append(out, model.DNSLineOption{
						ID:       canonicalID,
						Name:     name,
						Category: cat,
						ParentID: parentID,
					})
				}
				if canonicalID != "" {
					nextParent = canonicalID
				}
			}
			if len(node.SubGroup) > 0 {
				walk(node.SubGroup, cat, nextParent, depth+1)
			}
		}
	}
	walk(items, "", "", 0)
	if !seen[model.TencentDNSDefaultLine] {
		out = append([]model.DNSLineOption{{ID: model.TencentDNSDefaultLine, Name: "默认", Category: "default"}}, out...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, oki := presetOrder[out[i].ID]
		rj, okj := presetOrder[out[j].ID]
		if oki && okj {
			return ri < rj
		}
		if oki != okj {
			return oki
		}
		return false
	})
	return out
}

func (p *tencentDNSProvider) ListLines(ctx context.Context) (dnsLineListResult, error) {
	fallback := func(warning string) dnsLineListResult {
		return dnsLineListResult{
			Provider:  string(model.DNSProviderTencentDNS),
			Supported: true,
			Source:    "preset",
			Warning:   warning,
			Lines:     tencentDNSPresetLines(),
		}
	}
	lineCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var resp struct {
		Response struct {
			LineList []tencentDNSLineItem `json:"LineList"`
		} `json:"Response"`
	}
	if err := p.call(lineCtx, "DescribeRecordLineCategoryList", map[string]any{"Domain": p.credential.ZoneName}, &resp); err != nil {
		if ctx.Err() != nil {
			return dnsLineListResult{}, ctx.Err()
		}
		return fallback("未能读取腾讯云 DNSPod 完整线路列表，当前仅显示常用预设线路"), nil
	}
	if len(resp.Response.LineList) == 0 {
		return fallback("腾讯云 DNSPod 未返回线路列表，当前仅显示常用预设线路"), nil
	}
	lines := flattenTencentDNSLines(resp.Response.LineList)
	if len(lines) == 0 {
		return fallback("腾讯云 DNSPod 未返回可用线路，当前仅显示常用预设线路"), nil
	}
	return dnsLineListResult{
		Provider:  string(model.DNSProviderTencentDNS),
		Supported: true,
		Source:    "live",
		Lines:     lines,
	}, nil
}
