package core

import (
	"bytes"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestNormalizeAutoSNIConfigValidation(t *testing.T) {
	cfg, err := NormalizeAutoSNIConfig(AutoSNIConfig{
		Enabled:         true,
		BaseDomain:      "AAA.COM.",
		SubdomainPrefix: ".SpeedTest.",
		Template:        "",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.BaseDomain != "aaa.com" || cfg.SubdomainPrefix != "speedtest" || cfg.Template != DefaultAutoSNITemplate {
		t.Fatalf("normalized config = %+v", cfg)
	}

	cases := []struct {
		name string
		cfg  AutoSNIConfig
	}{
		{name: "enabled without base domain", cfg: AutoSNIConfig{Enabled: true}},
		{name: "invalid base domain", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "*.aaa.com"}},
		{name: "invalid subdomain prefix", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "aaa.com", SubdomainPrefix: "bad_prefix"}},
		{name: "dot inside template", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "aaa.com", Template: "{region}.{server}"}},
		{name: "unknown placeholder", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "aaa.com", Template: "{region}-{protocol}"}},
		{name: "unclosed placeholder", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "aaa.com", Template: "{region-{server}"}},
		{name: "only hyphens", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "aaa.com", Template: "---"}},
		{name: "suffix too long", cfg: AutoSNIConfig{Enabled: true, BaseDomain: "aaa.com", SubdomainPrefix: strings.Repeat("a.", 120) + "b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAutoSNIConfig(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestGenerateAutoSNIServerNameAndRegionRules(t *testing.T) {
	baseCfg := AutoSNIConfig{
		Enabled:         true,
		BaseDomain:      "aaa.com",
		SubdomainPrefix: "speedtest",
		Template:        "{region}-{server}",
	}

	t.Run("ascii name avoids duplicate region prefix", func(t *testing.T) {
		res, err := GenerateAutoSNI(baseCfg, AutoSNIInput{
			Server: model.Server{ID: 1, Name: "HK-DMIT-01", RegionMode: "manual", RegionCode: "HK"},
		})
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if res.Domain != "hk-dmit-01.speedtest.aaa.com" {
			t.Fatalf("domain = %q", res.Domain)
		}
		if res.WildcardDomain != "*.speedtest.aaa.com" {
			t.Fatalf("wildcard = %q", res.WildcardDomain)
		}
	})

	t.Run("pure chinese name falls back to s<id>", func(t *testing.T) {
		res, err := GenerateAutoSNI(baseCfg, AutoSNIInput{
			Server: model.Server{ID: 3, Name: "香港主力", DetectedRegionCode: "HK"},
		})
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if res.Domain != "hk-s3.speedtest.aaa.com" {
			t.Fatalf("domain = %q, want hk-s3.speedtest.aaa.com", res.Domain)
		}
	})

	t.Run("server name equal to region avoids hk-hk", func(t *testing.T) {
		res, err := GenerateAutoSNI(baseCfg, AutoSNIInput{
			Server: model.Server{ID: 4, Name: "HK", DetectedRegionCode: "HK"},
		})
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if res.Domain != "hk-s4.speedtest.aaa.com" {
			t.Fatalf("domain = %q", res.Domain)
		}
	})

	t.Run("unresolved region never emits aq", func(t *testing.T) {
		res, err := GenerateAutoSNI(baseCfg, AutoSNIInput{
			Server: model.Server{ID: 7, Name: "东京节点"},
		})
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if res.Domain != "s7.speedtest.aaa.com" {
			t.Fatalf("domain = %q, want s7.speedtest.aaa.com", res.Domain)
		}
	})

	t.Run("empty prefix generates directly under base domain", func(t *testing.T) {
		cfg := baseCfg
		cfg.SubdomainPrefix = ""
		res, err := GenerateAutoSNI(cfg, AutoSNIInput{
			Server: model.Server{ID: 2, Name: "JP-IIJ", DetectedRegionCode: "JP"},
		})
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if res.Domain != "jp-iij.aaa.com" || res.WildcardDomain != "*.aaa.com" {
			t.Fatalf("res = %+v", res)
		}
	})
}

func TestGenerateAutoSNISharingAndCollisionDeduplication(t *testing.T) {
	cfg := AutoSNIConfig{
		Enabled:         true,
		BaseDomain:      "aaa.com",
		SubdomainPrefix: "speedtest",
		Template:        "{region}-{server}",
	}
	existing := []model.Inbound{
		{ID: 10, ServerID: 3, CertificateDomain: "hk-dmit.speedtest.aaa.com", CertificateMode: model.CertificateModeAuto},
	}

	// Same server shares SNI by default.
	sameServerRes, err := GenerateAutoSNI(cfg, AutoSNIInput{
		Server:           model.Server{ID: 3, Name: "DMIT", DetectedRegionCode: "HK"},
		ExistingInbounds: existing,
	})
	if err != nil {
		t.Fatalf("same server: %v", err)
	}
	if sameServerRes.Domain != "hk-dmit.speedtest.aaa.com" {
		t.Fatalf("same server domain = %q, want shared hk-dmit.speedtest.aaa.com", sameServerRes.Domain)
	}

	// Another server with identical slug deduplicates to -2.
	otherServerRes, err := GenerateAutoSNI(cfg, AutoSNIInput{
		Server:           model.Server{ID: 5, Name: "DMIT", DetectedRegionCode: "HK"},
		ExistingInbounds: existing,
	})
	if err != nil {
		t.Fatalf("other server: %v", err)
	}
	if otherServerRes.Domain != "hk-dmit-2.speedtest.aaa.com" {
		t.Fatalf("other server domain = %q, want hk-dmit-2.speedtest.aaa.com", otherServerRes.Domain)
	}

	// UniquePerInbound forces a fresh suffix even on the same server.
	uniqueCfg := cfg
	uniqueCfg.UniquePerInbound = true
	uniqueRes, err := GenerateAutoSNI(uniqueCfg, AutoSNIInput{
		Server:           model.Server{ID: 3, Name: "DMIT", DetectedRegionCode: "HK"},
		ExistingInbounds: existing,
	})
	if err != nil {
		t.Fatalf("unique per inbound: %v", err)
	}
	if uniqueRes.Domain != "hk-dmit-2.speedtest.aaa.com" {
		t.Fatalf("unique domain = %q, want hk-dmit-2.speedtest.aaa.com", uniqueRes.Domain)
	}
}

func TestGenerateAutoSNIRandomAndAvoidDomain(t *testing.T) {
	cfg := AutoSNIConfig{
		Enabled:         true,
		BaseDomain:      "aaa.com",
		SubdomainPrefix: "speedtest",
		Template:        "{region}-{rand4}",
	}
	// First 4 bytes produce "aaaa", next 4 bytes produce "bbbb".
	reader := bytes.NewReader([]byte{0, 0, 0, 0, 1, 1, 1, 1})
	res, err := GenerateAutoSNI(cfg, AutoSNIInput{
		Server:      model.Server{ID: 1, Name: "Node", DetectedRegionCode: "SG"},
		AvoidDomain: "sg-aaaa.speedtest.aaa.com",
		RandReader:  reader,
	})
	if err != nil {
		t.Fatalf("random generate: %v", err)
	}
	if res.Domain != "sg-bbbb.speedtest.aaa.com" || !res.TemplateHasRandom {
		t.Fatalf("res = %+v", res)
	}
}
