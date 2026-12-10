package core

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

const (
	DefaultAutoSNITemplate     = "{region}-{server}"
	MaxAutoSNITemplateLength   = 64
	MaxAutoSNIServerSlugLength = 24
	MaxAutoSNISuffixLength     = 240
	autoSNIRandAlphabet        = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// AutoSNIConfig defines the global automatic SNI generation policy.
// Generated SNIs never create A/AAAA DNS records on their own; they supply the
// TLS certificate_domain (SNI) and are always a single DNS label beneath the
// fixed suffix (<prefix>.<base_domain> or <base_domain>) so one wildcard
// certificate covers every generated host.
type AutoSNIConfig struct {
	Enabled          bool   `json:"enabled"`
	BaseDomain       string `json:"base_domain"`
	SubdomainPrefix  string `json:"subdomain_prefix"`
	Template         string `json:"template"`
	UniquePerInbound bool   `json:"unique_per_inbound"`
}

type AutoSNIInput struct {
	Server           model.Server
	Port             int
	ExistingInbounds []model.Inbound
	ExcludeInboundID int64
	AvoidDomain      string
	RandReader       io.Reader
}

type AutoSNIResult struct {
	Domain            string `json:"domain"`
	Label             string `json:"label"`
	Suffix            string `json:"suffix"`
	WildcardDomain    string `json:"wildcard_domain"`
	TemplateHasRandom bool   `json:"template_has_random"`
}

type autoSNIPart struct {
	literal string
	token   string
}

var allowedAutoSNITokens = map[string]int{
	"region":    0,
	"server":    0,
	"server_id": 0,
	"port":      0,
	"rand":      6,
	"rand4":     4,
	"rand6":     6,
	"rand8":     8,
}

func NormalizeAutoSNIDomain(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func IsValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func IsValidDNSDomain(raw string) bool {
	domain := NormalizeAutoSNIDomain(raw)
	if len(domain) < 3 || len(domain) > 253 || strings.Contains(domain, "..") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !IsValidDNSLabel(label) {
			return false
		}
	}
	return true
}

func NormalizeAutoSNISubdomainPrefix(raw string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func IsValidAutoSNISubdomainPrefix(raw string) bool {
	prefix := NormalizeAutoSNISubdomainPrefix(raw)
	if prefix == "" {
		return true
	}
	if len(prefix) > 190 || strings.Contains(prefix, "..") {
		return false
	}
	for _, label := range strings.Split(prefix, ".") {
		if !IsValidDNSLabel(label) {
			return false
		}
	}
	return true
}

func AutoSNISuffix(baseDomain, subdomainPrefix string) string {
	base := NormalizeAutoSNIDomain(baseDomain)
	if base == "" {
		return ""
	}
	prefix := NormalizeAutoSNISubdomainPrefix(subdomainPrefix)
	if prefix == "" {
		return base
	}
	return prefix + "." + base
}

func parseAutoSNITemplate(raw string) ([]autoSNIPart, string, error) {
	tpl := strings.ToLower(strings.TrimSpace(raw))
	if tpl == "" {
		tpl = DefaultAutoSNITemplate
	}
	if len(tpl) > MaxAutoSNITemplateLength {
		return nil, "", fmt.Errorf("自动 SNI 模板长度不能超过 %d 个字符", MaxAutoSNITemplateLength)
	}
	parts := make([]autoSNIPart, 0, 8)
	hasMeaningful := false
	for i := 0; i < len(tpl); {
		switch tpl[i] {
		case '{':
			end := strings.IndexByte(tpl[i+1:], '}')
			if end < 0 {
				return nil, "", errors.New("自动 SNI 模板存在未闭合的占位符")
			}
			token := strings.TrimSpace(tpl[i+1 : i+1+end])
			if _, ok := allowedAutoSNITokens[token]; !ok {
				return nil, "", fmt.Errorf("不支持的自动 SNI 占位符 {%s}；支持：{region}、{server}、{server_id}、{port}、{rand}、{rand4}、{rand6}、{rand8}", token)
			}
			parts = append(parts, autoSNIPart{token: token})
			hasMeaningful = true
			i += end + 2
		case '}':
			return nil, "", errors.New("自动 SNI 模板存在多余的 }")
		default:
			start := i
			for i < len(tpl) && tpl[i] != '{' && tpl[i] != '}' {
				c := tpl[i]
				if c == '.' {
					return nil, "", errors.New("自动 SNI 模板中不能包含点号（.），以确保生成结果保持单层并可被泛域名证书覆盖")
				}
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
					return nil, "", fmt.Errorf("自动 SNI 模板包含非法字符 %q，仅允许字母、数字、连字符和占位符", string(c))
				}
				if c != '-' {
					hasMeaningful = true
				}
				i++
			}
			parts = append(parts, autoSNIPart{literal: tpl[start:i]})
		}
	}
	if !hasMeaningful {
		return nil, "", errors.New("自动 SNI 模板不能为空或只包含连字符")
	}
	return parts, tpl, nil
}

func AutoSNITemplateHasRandom(raw string) bool {
	parts, _, err := parseAutoSNITemplate(raw)
	if err != nil {
		return false
	}
	for _, part := range parts {
		if allowedAutoSNITokens[part.token] > 0 {
			return true
		}
	}
	return false
}

func AutoSNITemplateUsesPort(raw string) bool {
	parts, _, err := parseAutoSNITemplate(raw)
	if err != nil {
		return false
	}
	for _, part := range parts {
		if part.token == "port" {
			return true
		}
	}
	return false
}

func NormalizeAutoSNIConfig(cfg AutoSNIConfig) (AutoSNIConfig, error) {
	cfg.BaseDomain = NormalizeAutoSNIDomain(cfg.BaseDomain)
	cfg.SubdomainPrefix = NormalizeAutoSNISubdomainPrefix(cfg.SubdomainPrefix)
	_, normalizedTemplate, err := parseAutoSNITemplate(cfg.Template)
	if err != nil {
		return AutoSNIConfig{}, err
	}
	cfg.Template = normalizedTemplate
	if cfg.Enabled && cfg.BaseDomain == "" {
		return AutoSNIConfig{}, errors.New("启用自动 SNI 需要设置基础域名")
	}
	if cfg.BaseDomain != "" && !IsValidDNSDomain(cfg.BaseDomain) {
		return AutoSNIConfig{}, errors.New("基础域名格式无效，请填写合法域名（例如 example.com）")
	}
	if !IsValidAutoSNISubdomainPrefix(cfg.SubdomainPrefix) {
		return AutoSNIConfig{}, errors.New("次级域名前缀格式无效，仅允许小写字母、数字、连字符和点号")
	}
	if cfg.BaseDomain != "" {
		suffix := AutoSNISuffix(cfg.BaseDomain, cfg.SubdomainPrefix)
		if len(suffix) > MaxAutoSNISuffixLength || !IsValidDNSDomain(suffix) {
			return AutoSNIConfig{}, errors.New("次级域名与基础域名总长度过长或格式无效")
		}
	}
	return cfg, nil
}

func GenerateAutoSNI(cfg AutoSNIConfig, input AutoSNIInput) (AutoSNIResult, error) {
	normalized, err := NormalizeAutoSNIConfig(cfg)
	if err != nil {
		return AutoSNIResult{}, err
	}
	if normalized.BaseDomain == "" {
		return AutoSNIResult{}, errors.New("请先设置自动 SNI 的基础域名")
	}
	parts, _, err := parseAutoSNITemplate(normalized.Template)
	if err != nil {
		return AutoSNIResult{}, err
	}
	suffix := AutoSNISuffix(normalized.BaseDomain, normalized.SubdomainPrefix)
	maxLabel := 253 - 1 - len(suffix)
	if maxLabel > 63 {
		maxLabel = 63
	}
	if maxLabel < 1 {
		return AutoSNIResult{}, errors.New("次级域名与基础域名总长度过长，无法生成有效子域名")
	}

	reader := input.RandReader
	if reader == nil {
		reader = rand.Reader
	}

	hasRegionToken := false
	hasServerToken := false
	hasRandomToken := false
	for _, part := range parts {
		switch part.token {
		case "region":
			hasRegionToken = true
		case "server":
			hasServerToken = true
		default:
			if allowedAutoSNITokens[part.token] > 0 {
				hasRandomToken = true
			}
		}
	}

	regionCode, _ := EffectiveServerRegion(input.Server)
	region := strings.ToLower(regionCode)
	serverSlug := autoSNIServerSlug(input.Server)
	if hasRegionToken && hasServerToken && region != "" {
		if serverSlug == region {
			if input.Server.ID > 0 {
				serverSlug = "s" + strconv.FormatInt(input.Server.ID, 10)
			} else {
				serverSlug = ""
			}
		} else if strings.HasPrefix(serverSlug, region+"-") {
			trimmed := strings.Trim(strings.TrimPrefix(serverSlug, region+"-"), "-")
			if trimmed != "" {
				serverSlug = trimmed
			}
		}
	}

	otherServerUsed := map[string]bool{}
	sameServerUsed := map[string]bool{}
	for _, inbound := range input.ExistingInbounds {
		if input.ExcludeInboundID > 0 && inbound.ID == input.ExcludeInboundID {
			continue
		}
		domain := NormalizeAutoSNIDomain(inbound.CertificateDomain)
		if domain == "" && inbound.CertificateMode != model.CertificateModeExternal {
			domain = NormalizeAutoSNIDomain(inbound.DNSDomain)
		}
		if domain == "" {
			continue
		}
		if input.Server.ID > 0 && inbound.ServerID == input.Server.ID {
			sameServerUsed[domain] = true
		} else {
			otherServerUsed[domain] = true
		}
	}
	avoid := NormalizeAutoSNIDomain(input.AvoidDomain)
	isTaken := func(domain string) bool {
		if otherServerUsed[domain] {
			return true
		}
		if (normalized.UniquePerInbound || hasRandomToken) && sameServerUsed[domain] {
			return true
		}
		if avoid != "" && (hasRandomToken || normalized.UniquePerInbound) && domain == avoid {
			return true
		}
		return false
	}

	renderOnce := func() (string, error) {
		var builder strings.Builder
		for _, part := range parts {
			if part.token == "" {
				builder.WriteString(part.literal)
				continue
			}
			switch part.token {
			case "region":
				builder.WriteString(region)
			case "server":
				builder.WriteString(serverSlug)
			case "server_id":
				if input.Server.ID > 0 {
					builder.WriteString(strconv.FormatInt(input.Server.ID, 10))
				} else {
					builder.WriteString("1")
				}
			case "port":
				if input.Port > 0 {
					builder.WriteString(strconv.Itoa(input.Port))
				}
			default:
				randLen := allowedAutoSNITokens[part.token]
				token, randErr := randomAutoSNIToken(reader, randLen)
				if randErr != nil {
					return "", randErr
				}
				builder.WriteString(token)
			}
		}
		label := cleanDNSLabel(builder.String(), maxLabel)
		if label == "" {
			if input.Server.ID > 0 {
				label = cleanDNSLabel("s"+strconv.FormatInt(input.Server.ID, 10), maxLabel)
			} else {
				token, randErr := randomAutoSNIToken(reader, min(6, maxLabel))
				if randErr != nil {
					return "", randErr
				}
				label = cleanDNSLabel(token, maxLabel)
			}
		}
		return label, nil
	}

	var chosenLabel string
	if hasRandomToken {
		for attempt := 0; attempt < 32; attempt++ {
			label, renderErr := renderOnce()
			if renderErr != nil {
				return AutoSNIResult{}, renderErr
			}
			fqdn := label + "." + suffix
			if !isTaken(fqdn) {
				chosenLabel = label
				break
			}
		}
		if chosenLabel == "" {
			base, renderErr := renderOnce()
			if renderErr != nil {
				return AutoSNIResult{}, renderErr
			}
			extra, randErr := randomAutoSNIToken(reader, 4)
			if randErr != nil {
				return AutoSNIResult{}, randErr
			}
			chosenLabel = appendDNSLabelSuffix(base, "-"+extra, maxLabel)
		}
	} else {
		base, renderErr := renderOnce()
		if renderErr != nil {
			return AutoSNIResult{}, renderErr
		}
		if !isTaken(base + "." + suffix) {
			chosenLabel = base
		} else {
			for n := 2; n < 10000; n++ {
				candidate := appendDNSLabelSuffix(base, "-"+strconv.Itoa(n), maxLabel)
				if !isTaken(candidate + "." + suffix) {
					chosenLabel = candidate
					break
				}
			}
			if chosenLabel == "" {
				extra, randErr := randomAutoSNIToken(reader, 6)
				if randErr != nil {
					return AutoSNIResult{}, randErr
				}
				chosenLabel = appendDNSLabelSuffix(base, "-"+extra, maxLabel)
			}
		}
	}

	fqdn := chosenLabel + "." + suffix
	if !IsValidDNSDomain(fqdn) {
		return AutoSNIResult{}, fmt.Errorf("生成的 SNI 域名 %q 无效", fqdn)
	}
	return AutoSNIResult{
		Domain:            fqdn,
		Label:             chosenLabel,
		Suffix:            suffix,
		WildcardDomain:    "*." + suffix,
		TemplateHasRandom: hasRandomToken,
	}, nil
}

func autoSNIServerSlug(server model.Server) string {
	slug := cleanDNSLabel(server.Name, MaxAutoSNIServerSlugLength)
	if slug != "" {
		return slug
	}
	if server.ID > 0 {
		return "s" + strconv.FormatInt(server.ID, 10)
	}
	return "node"
}

func cleanDNSLabel(raw string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	var builder strings.Builder
	prevDash := true
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			builder.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			builder.WriteByte('-')
			prevDash = true
		}
	}
	cleaned := strings.Trim(builder.String(), "-")
	if len(cleaned) > maxLen {
		cleaned = strings.TrimRight(cleaned[:maxLen], "-")
	}
	return cleaned
}

func appendDNSLabelSuffix(base, suffix string, maxLen int) string {
	if len(suffix) >= maxLen {
		return cleanDNSLabel(suffix, maxLen)
	}
	headMax := maxLen - len(suffix)
	head := base
	if len(head) > headMax {
		head = strings.TrimRight(head[:headMax], "-")
	}
	if head == "" {
		return cleanDNSLabel(suffix, maxLen)
	}
	return head + suffix
}

func randomAutoSNIToken(reader io.Reader, length int) (string, error) {
	if length <= 0 {
		return "", nil
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return "", fmt.Errorf("generate random SNI token: %w", err)
	}
	out := make([]byte, length)
	for i, b := range buf {
		out[i] = autoSNIRandAlphabet[int(b)%len(autoSNIRandAlphabet)]
	}
	return string(out), nil
}
