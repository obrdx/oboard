package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

const (
	settingAutoSNIEnabled          = "auto_sni_enabled"
	settingAutoSNIBaseDomain       = "auto_sni_base_domain"
	settingAutoSNISubdomainPrefix  = "auto_sni_subdomain_prefix"
	settingAutoSNITemplate         = "auto_sni_template"
	settingAutoSNIUniquePerInbound = "auto_sni_unique_per_inbound"
)

type autoSNISettingsPatch struct {
	Enabled          *bool
	BaseDomain       *string
	SubdomainPrefix  *string
	Template         *string
	UniquePerInbound *bool
}

func (p autoSNISettingsPatch) hasAny() bool {
	return p.Enabled != nil || p.BaseDomain != nil || p.SubdomainPrefix != nil || p.Template != nil || p.UniquePerInbound != nil
}

func autoSNIConfigFromSettings(items map[string]string) core.AutoSNIConfig {
	tpl := strings.TrimSpace(items[settingAutoSNITemplate])
	if tpl == "" {
		tpl = core.DefaultAutoSNITemplate
	}
	return core.AutoSNIConfig{
		Enabled:          settingBool(items, settingAutoSNIEnabled, false),
		BaseDomain:       core.NormalizeAutoSNIDomain(items[settingAutoSNIBaseDomain]),
		SubdomainPrefix:  core.NormalizeAutoSNISubdomainPrefix(items[settingAutoSNISubdomainPrefix]),
		Template:         tpl,
		UniquePerInbound: settingBool(items, settingAutoSNIUniquePerInbound, false),
	}
}

func validateAndNormalizeAutoSNISettings(current map[string]string, patch autoSNISettingsPatch) (map[string]string, core.AutoSNIConfig, error) {
	cfg := autoSNIConfigFromSettings(current)
	if patch.Enabled != nil {
		cfg.Enabled = *patch.Enabled
	}
	if patch.BaseDomain != nil {
		cfg.BaseDomain = *patch.BaseDomain
	}
	if patch.SubdomainPrefix != nil {
		cfg.SubdomainPrefix = *patch.SubdomainPrefix
	}
	if patch.Template != nil {
		cfg.Template = *patch.Template
	}
	if patch.UniquePerInbound != nil {
		cfg.UniquePerInbound = *patch.UniquePerInbound
	}
	normalized, err := core.NormalizeAutoSNIConfig(cfg)
	if err != nil {
		return nil, core.AutoSNIConfig{}, err
	}
	updates := map[string]string{}
	if patch.Enabled != nil {
		updates[settingAutoSNIEnabled] = strconv.FormatBool(normalized.Enabled)
	}
	if patch.BaseDomain != nil {
		updates[settingAutoSNIBaseDomain] = normalized.BaseDomain
	}
	if patch.SubdomainPrefix != nil {
		updates[settingAutoSNISubdomainPrefix] = normalized.SubdomainPrefix
	}
	if patch.Template != nil {
		updates[settingAutoSNITemplate] = normalized.Template
	}
	if patch.UniquePerInbound != nil {
		updates[settingAutoSNIUniquePerInbound] = strconv.FormatBool(normalized.UniquePerInbound)
	}
	return updates, normalized, nil
}

type autoSNIPreviewRequest struct {
	ServerID         int64   `json:"server_id"`
	Port             int     `json:"port"`
	ExcludeInboundID int64   `json:"exclude_inbound_id"`
	AvoidDomain      string  `json:"avoid_domain"`
	BaseDomain       *string `json:"base_domain"`
	SubdomainPrefix  *string `json:"subdomain_prefix"`
	Template         *string `json:"template"`
	UniquePerInbound *bool   `json:"unique_per_inbound"`
}

type autoSNICertificateSummary struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Domains  []string `json:"domains"`
	Wildcard bool     `json:"wildcard"`
}

type autoSNIPreviewResponse struct {
	Configured              bool                       `json:"configured"`
	Enabled                 bool                       `json:"enabled"`
	Domain                  string                     `json:"domain"`
	Label                   string                     `json:"label"`
	Suffix                  string                     `json:"suffix"`
	WildcardDomain          string                     `json:"wildcard_domain"`
	TemplateHasRandom       bool                       `json:"template_has_random"`
	TemplateUsesPort        bool                       `json:"template_uses_port"`
	DNSSyncCreated          bool                       `json:"dns_sync_created"`
	CertificatePreference   string                     `json:"certificate_preference"`
	IssuanceDomain          string                     `json:"issuance_domain"`
	CoveredByCertificate    *autoSNICertificateSummary `json:"covered_by_certificate,omitempty"`
	RootWildcardNotCovering bool                       `json:"root_wildcard_not_covering"`
	DNSCredential           *dnsCredentialRef          `json:"dns_credential,omitempty"`
	SampleServer            bool                       `json:"sample_server"`
}

func (s *Server) previewAutoSNI(ctx context.Context, principal application.Principal, req autoSNIPreviewRequest) (autoSNIPreviewResponse, error) {
	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		return autoSNIPreviewResponse{}, err
	}
	cfg := autoSNIConfigFromSettings(settings)
	savedEnabled := cfg.Enabled
	hasOverride := req.BaseDomain != nil || req.SubdomainPrefix != nil || req.Template != nil || req.UniquePerInbound != nil
	if req.BaseDomain != nil {
		cfg.BaseDomain = *req.BaseDomain
	}
	if req.SubdomainPrefix != nil {
		cfg.SubdomainPrefix = *req.SubdomainPrefix
	}
	if req.Template != nil {
		cfg.Template = *req.Template
	}
	if req.UniquePerInbound != nil {
		cfg.UniquePerInbound = *req.UniquePerInbound
	}
	// Preview can inspect an unsaved draft even before enabled is toggled on.
	cfg.Enabled = false
	normalized, err := core.NormalizeAutoSNIConfig(cfg)
	if err != nil {
		return autoSNIPreviewResponse{}, err
	}
	preference := strings.ToLower(strings.TrimSpace(settings["certificate_default_preference"]))
	if preference != "wildcard" {
		preference = "subdomain"
	}
	if normalized.BaseDomain == "" {
		if hasOverride {
			return autoSNIPreviewResponse{}, errors.New("请先设置自动 SNI 的基础域名")
		}
		return autoSNIPreviewResponse{
			Configured:            false,
			Enabled:               savedEnabled,
			DNSSyncCreated:        false,
			CertificatePreference: preference,
		}, nil
	}

	var targetServer model.Server
	sampleServer := false
	if req.ServerID > 0 {
		if !principal.AllowsInt64("server_ids", req.ServerID) {
			return autoSNIPreviewResponse{}, errors.New("server is outside the authorized resource boundary")
		}
		srv, srvErr := s.store.GetServer(ctx, req.ServerID)
		if errors.Is(srvErr, sql.ErrNoRows) {
			return autoSNIPreviewResponse{}, errors.New("服务器不存在")
		}
		if srvErr != nil {
			return autoSNIPreviewResponse{}, srvErr
		}
		targetServer = *srv
	} else {
		sampleServer = true
		targetServer = model.Server{ID: 1, Name: "HK-Node-01", RegionMode: "manual", RegionCode: "HK"}
	}

	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		return autoSNIPreviewResponse{}, err
	}
	if sampleServer {
		inbounds = nil
	}
	generated, err := core.GenerateAutoSNI(normalized, core.AutoSNIInput{
		Server:           targetServer,
		Port:             req.Port,
		ExistingInbounds: inbounds,
		ExcludeInboundID: req.ExcludeInboundID,
		AvoidDomain:      req.AvoidDomain,
	})
	if err != nil {
		return autoSNIPreviewResponse{}, err
	}

	selectionMode := certificateSelectionMode(model.CertificateModeAuto, preference)
	issuanceDomain, _ := certificateIssuanceDomain(selectionMode, generated.Domain)
	if issuanceDomain == "" {
		issuanceDomain = generated.Domain
	}

	resp := autoSNIPreviewResponse{
		Configured:            true,
		Enabled:               savedEnabled,
		Domain:                generated.Domain,
		Label:                 generated.Label,
		Suffix:                generated.Suffix,
		WildcardDomain:        generated.WildcardDomain,
		TemplateHasRandom:     generated.TemplateHasRandom,
		TemplateUsesPort:      core.AutoSNITemplateUsesPort(normalized.Template),
		DNSSyncCreated:        false,
		CertificatePreference: preference,
		IssuanceDomain:        issuanceDomain,
		SampleServer:          sampleServer,
	}

	now := time.Now()
	certificates, err := s.store.ListCertificates(ctx)
	if err == nil {
		if cert, certErr := selectCertificate(certificates, model.CertificateModeAuto, nil, generated.Domain, preference, now); certErr == nil {
			resp.CoveredByCertificate = &autoSNICertificateSummary{
				ID:       cert.ID,
				Name:     cert.Name,
				Domains:  cert.Domains,
				Wildcard: cert.Wildcard,
			}
		} else if normalized.SubdomainPrefix != "" {
			rootWildcard := "*." + normalized.BaseDomain
			for _, cert := range certificates {
				if (cert.Status != model.CertificateStatusReady && cert.Status != model.CertificateStatusIssuing) || cert.Revision == "" || cert.NotAfter == nil || !cert.NotAfter.After(now) {
					continue
				}
				if containsCertificateDomain(cert.Domains, rootWildcard) {
					resp.RootWildcardNotCovering = true
					break
				}
			}
		}
	}

	credentials, err := s.store.ListDNSCredentials(ctx)
	if err == nil {
		covering := coveringDNSCredentialsFor(credentials, generated.Domain, targetServer.ID)
		if len(covering) > 0 {
			resp.DNSCredential = &dnsCredentialRef{
				ID:       covering[0].ID,
				Name:     covering[0].Name,
				Provider: string(covering[0].Provider),
			}
		}
	}

	return resp, nil
}

func (s *Server) handleInboundAutoSNIPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req autoSNIPreviewRequest
	if r.Body != nil {
		body, err := decodeOptionalJSONObject(r)
		if err != nil {
			fail(w, err, http.StatusBadRequest)
			return
		}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				fail(w, err, http.StatusBadRequest)
				return
			}
		}
	}
	principal := principalFromRequest(r)
	resp, err := s.previewAutoSNI(r.Context(), principal, req)
	if err != nil {
		fail(w, err, http.StatusBadRequest)
		return
	}
	write(w, http.StatusOK, resp)
}

func decodeOptionalJSONObject(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	var raw json.RawMessage
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	return raw, nil
}

func principalFromRequest(r *http.Request) application.Principal {
	if p, ok := apiPrincipal(r); ok {
		return p
	}
	if user := currentUser(r); user != nil {
		return application.HumanPrincipal(*user, currentRole(r), netip.Addr{})
	}
	return application.Principal{}
}

// resolveInboundAutoSNI generates an automatic SNI (certificate_domain) when
// explicitly requested (inbound.AutoSNI=true) or on create when global auto-SNI
// is enabled and no explicit certificate_domain was provided. Auto-SNI takes
// precedence over dns_domain and DDNS inheritance so TLS SNI stays decoupled
// from the client Host and shares one wildcard namespace; it never enables DNS
// record synchronization.
func (s *Server) resolveInboundAutoSNI(ctx context.Context, inbound *model.Inbound, current *model.Inbound, explicitCertificateDomain bool) error {
	if inbound == nil {
		return nil
	}
	requested := inbound.AutoSNI
	inbound.AutoSNI = false

	if requested && explicitCertificateDomain {
		return errors.New("auto_sni 与 certificate_domain 不能同时指定")
	}

	managed := inboundUsesManagedCertificate(*inbound)
	supportsExplicitAuto := inbound.CertificateMode == model.CertificateModeExplicit && inbound.TLS
	if !managed && !(requested && supportsExplicitAuto) {
		if requested {
			return errors.New("当前入口不使用托管 TLS 证书，无法使用自动 SNI")
		}
		return nil
	}

	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		return err
	}
	cfg := autoSNIConfigFromSettings(settings)

	shouldGenerate := requested || (current == nil && !explicitCertificateDomain && cfg.Enabled)
	if !shouldGenerate {
		return nil
	}
	if cfg.BaseDomain == "" {
		return errors.New("启用自动 SNI 需要先在「设置 → 节点 → 证书」配置基础域名")
	}
	if inbound.ServerID <= 0 {
		return nil
	}
	srv, err := s.store.GetServer(ctx, inbound.ServerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		return err
	}

	excludeID := int64(0)
	avoidDomain := ""
	if current != nil {
		excludeID = current.ID
		avoidDomain = current.CertificateDomain
	}

	// Allow explicit auto_sni=true even if global toggle is off, provided base_domain is configured.
	genCfg := cfg
	genCfg.Enabled = false
	generated, err := core.GenerateAutoSNI(genCfg, core.AutoSNIInput{
		Server:           *srv,
		Port:             inbound.Port,
		ExistingInbounds: inbounds,
		ExcludeInboundID: excludeID,
		AvoidDomain:      avoidDomain,
	})
	if err != nil {
		return err
	}
	inbound.CertificateDomain = generated.Domain
	return nil
}

func hasNonEmptyJSONString(fields map[string]json.RawMessage, key string) bool {
	raw, ok := fields[key]
	if !ok {
		return false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	return strings.TrimSpace(value) != ""
}
