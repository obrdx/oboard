package ruleset

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestConvertMihomoFormats(t *testing.T) {
	tests := []struct {
		format string
		body   string
		field  string
	}{
		{model.RoutingRuleSetFormatMihomoDomain, "payload:\n  - +.example.com\n  - exact.example\n", "domain_suffix"},
		{model.RoutingRuleSetFormatMihomoIPCIDR, "payload:\n  - 203.0.113.0/24,no-resolve\n", "ip_cidr"},
		{model.RoutingRuleSetFormatMihomoClassical, "payload:\n  - DOMAIN-SUFFIX,example.com\n  - IP-CIDR,203.0.113.0/24,no-resolve\n", "domain_suffix"},
	}
	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			converted, err := Convert(test.format, []byte(test.body))
			if err != nil {
				t.Fatal(err)
			}
			var document sourceDocument
			if err := json.Unmarshal(converted, &document); err != nil {
				t.Fatal(err)
			}
			if document.Version != 1 || len(document.Rules) == 0 || document.Rules[0][test.field] == nil {
				t.Fatalf("unexpected converted document: %s", converted)
			}
		})
	}
}

func TestConvertBlackmatrixClassicalSkipsNonDomainRules(t *testing.T) {
	converted, err := Convert(model.RoutingRuleSetFormatBlackmatrixClassical, []byte("payload:\n  - DOMAIN-SUFFIX,example.com\n  - PROCESS-NAME,curl\n  - URL-REGEX,^https://.*,REJECT\n"))
	if err != nil {
		t.Fatal(err)
	}
	var document sourceDocument
	if err := json.Unmarshal(converted, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Rules) != 1 || document.Rules[0]["domain_suffix"] == nil {
		t.Fatalf("converted rules = %s", converted)
	}
}

func TestConvertMihomoFailsStrictlyWithLine(t *testing.T) {
	_, err := Convert(model.RoutingRuleSetFormatMihomoClassical, []byte("payload:\n  - DOMAIN,example.com\n  - PROCESS-NAME,curl\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "PROCESS-NAME") {
		t.Fatalf("expected line-numbered strict error, got %v", err)
	}
}

func TestConvertSingBoxSourceCanonicalizes(t *testing.T) {
	converted, err := Convert(model.RoutingRuleSetFormatSingBoxSource, []byte(`{ "rules": [{"domain":["example.com"]}], "version": 1 }`))
	if err != nil {
		t.Fatal(err)
	}
	if string(converted) != `{"version":1,"rules":[{"domain":["example.com"]}]}` {
		t.Fatalf("unexpected canonical JSON %s", converted)
	}
}

func TestConvertMihomoGroupsRulesByMatchField(t *testing.T) {
	body := "payload:\n  - DOMAIN-SUFFIX,a.example\n  - DOMAIN-SUFFIX,b.example\n  - DOMAIN,exact.example\n  - IP-CIDR,203.0.113.0/24,no-resolve\n  - IP-CIDR,198.51.100.0/24\n"
	converted, err := Convert(model.RoutingRuleSetFormatMihomoClassical, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	var document sourceDocument
	if err := json.Unmarshal(converted, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Rules) != 3 {
		t.Fatalf("expected 3 grouped rule objects (domain_suffix, domain, ip_cidr), got %d: %s", len(document.Rules), converted)
	}
	if got := len(document.Rules[0]["domain_suffix"].([]any)); got != 2 {
		t.Fatalf("domain_suffix count = %d, want 2: %s", got, converted)
	}
	if got := len(document.Rules[1]["domain"].([]any)); got != 1 {
		t.Fatalf("domain count = %d, want 1: %s", got, converted)
	}
	if got := len(document.Rules[2]["ip_cidr"].([]any)); got != 2 {
		t.Fatalf("ip_cidr count = %d, want 2: %s", got, converted)
	}
}

func TestConvertDomainSuffixApexMatchingAndCaseNormalization(t *testing.T) {
	// +.example.com and DOMAIN-SUFFIX,Example.COM must NOT add a leading dot (matches apex + subdomains in sing-box),
	// whereas .subonly.example keeps its leading dot (subdomains only in Mihomo & sing-box).
	domainSet, err := Convert(model.RoutingRuleSetFormatMihomoDomain, []byte("payload:\n  - +.Example.COM\n  - .SubOnly.Example\n  - Exact.Example\n"))
	if err != nil {
		t.Fatal(err)
	}
	var doc sourceDocument
	if err := json.Unmarshal(domainSet, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 2 {
		t.Fatalf("unexpected domain rules: %s", domainSet)
	}
	suffixes := doc.Rules[0]["domain_suffix"].([]any)
	if len(suffixes) != 2 || suffixes[0] != "example.com" || suffixes[1] != ".subonly.example" {
		t.Fatalf("domain_suffix = %#v, want [example.com .subonly.example]", suffixes)
	}
	domains := doc.Rules[1]["domain"].([]any)
	if len(domains) != 1 || domains[0] != "exact.example" {
		t.Fatalf("domain = %#v, want [exact.example]", domains)
	}

	classical, err := Convert(model.RoutingRuleSetFormatMihomoClassical, []byte("payload:\n  - DOMAIN-SUFFIX,OpenAI.COM\n  - DOMAIN,API.OpenAI.COM\n  - DOMAIN-KEYWORD,ChatGPT\n"))
	if err != nil {
		t.Fatal(err)
	}
	var classicalDoc sourceDocument
	if err := json.Unmarshal(classical, &classicalDoc); err != nil {
		t.Fatal(err)
	}
	if got := classicalDoc.Rules[0]["domain_suffix"].([]any)[0]; got != "openai.com" {
		t.Fatalf("DOMAIN-SUFFIX = %#v, want openai.com", got)
	}
	if got := classicalDoc.Rules[1]["domain"].([]any)[0]; got != "api.openai.com" {
		t.Fatalf("DOMAIN = %#v, want api.openai.com", got)
	}
	if got := classicalDoc.Rules[2]["domain_keyword"].([]any)[0]; got != "chatgpt" {
		t.Fatalf("DOMAIN-KEYWORD = %#v, want chatgpt", got)
	}
}

func TestConvertRejectsUnsupportedGeoFieldsAndAcceptsSingBoxV2V3(t *testing.T) {
	if _, err := Convert(model.RoutingRuleSetFormatMihomoClassical, []byte("payload:\n  - GEOIP,CN\n")); err == nil {
		t.Fatal("expected mihomo_classical GEOIP to be rejected")
	}
	if _, err := Convert(model.RoutingRuleSetFormatMihomoClassical, []byte("payload:\n  - GEOSITE,cn\n")); err == nil {
		t.Fatal("expected mihomo_classical GEOSITE to be rejected")
	}
	bm, err := Convert(model.RoutingRuleSetFormatBlackmatrixClassical, []byte("payload:\n  - DOMAIN-SUFFIX,example.com\n  - GEOIP,CN\n  - GEOSITE,cn\n"))
	if err != nil {
		t.Fatalf("blackmatrix should skip unsupported GEOIP/GEOSITE: %v", err)
	}
	if strings.Contains(string(bm), `"geoip"`) || strings.Contains(string(bm), `"geosite"`) {
		t.Fatalf("blackmatrix leaked unsupported geo fields: %s", bm)
	}

	for _, ver := range []int{1, 2, 3} {
		raw := []byte(`{"version":` + string(rune('0'+ver)) + `,"rules":[{"domain":["example.com"]}]}`)
		if _, err := Convert(model.RoutingRuleSetFormatSingBoxSource, raw); err != nil {
			t.Fatalf("sing-box source v%d rejected: %v", ver, err)
		}
	}
	if _, err := Convert(model.RoutingRuleSetFormatSingBoxSource, []byte(`{"version":4,"rules":[{"domain":["example.com"]}]}`)); err == nil {
		t.Fatal("expected sing-box source v4 to be rejected")
	}
}
