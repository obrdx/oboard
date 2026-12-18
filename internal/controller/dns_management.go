package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

type dnsLineCacheKey struct {
	credentialID int64
	zoneName     string
}

type dnsLineCacheEntry struct {
	result    dnsLineListResult
	expiresAt time.Time
}

const dnsLineCacheTTL = 5 * time.Minute

type dnsCredentialRequest struct {
	Name     string                    `json:"name"`
	Provider model.DNSProvider         `json:"provider"`
	ZoneName string                    `json:"zone_name"`
	ZoneID   string                    `json:"zone_id"`
	Zones    []model.DNSCredentialZone `json:"zones"`
	Config   map[string]string         `json:"config"`
	Enabled  *bool                     `json:"enabled"`
}

func (s *Server) dnsCredentials(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := s.store.ListDNSCredentials(r.Context())
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"dns_credentials": items})
	case http.MethodPost:
		var req dnsCredentialRequest
		if !decode(w, r, &req) {
			return
		}
		credential, err := s.buildDNSCredential(r.Context(), req, nil)
		if err != nil {
			fail(w, err, 400)
			return
		}
		if err := s.store.CreateDNSCredential(r.Context(), credential); err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "create", "dns_credential", strconv.FormatInt(credential.ID, 10))
		write(w, 201, map[string]any{"dns_credential": credential})
	default:
		method(w)
	}
}

func (s *Server) dnsCredentialSubroutes(w http.ResponseWriter, r *http.Request) {
	parts := pathParts(r.URL.Path, "/api/v1/dns-credentials/")
	if len(parts) == 0 {
		fail(w, errors.New("missing DNS credential id"), 400)
		return
	}
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || id <= 0 {
		fail(w, errors.New("invalid DNS credential id"), 400)
		return
	}
	if len(parts) == 2 && parts[1] == "verify" {
		if r.Method != http.MethodPost {
			method(w)
			return
		}
		s.verifyDNSCredential(w, r, id)
		return
	}
	if len(parts) != 1 {
		fail(w, errors.New("unknown DNS credential route"), 404)
		return
	}
	current, err := s.store.GetDNSCredential(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	switch r.Method {
	case http.MethodGet:
		write(w, 200, map[string]any{"dns_credential": current})
	case http.MethodPatch:
		var req dnsCredentialRequest
		if !decode(w, r, &req) {
			return
		}
		credential, err := s.buildDNSCredential(r.Context(), req, current)
		if err != nil {
			fail(w, err, 400)
			return
		}
		credential.ID = id
		if err := s.store.UpdateDNSCredential(r.Context(), credential); err != nil {
			fail(w, err, 500)
			return
		}
		s.invalidateDNSLineCache(id)
		auditReq(s, r, "update", "dns_credential", strconv.FormatInt(id, 10))
		write(w, 200, map[string]any{"dns_credential": credential})
	case http.MethodDelete:
		if err := s.ensureDNSCredentialUnused(r.Context(), id); err != nil {
			fail(w, err, http.StatusConflict)
			return
		}
		if err := s.store.DeleteDNSCredential(r.Context(), id); err != nil {
			fail(w, err, 500)
			return
		}
		s.invalidateDNSLineCache(id)
		auditReq(s, r, "delete", "dns_credential", strconv.FormatInt(id, 10))
		write(w, 200, map[string]any{"deleted": true})
	default:
		method(w)
	}
}

func (s *Server) buildDNSCredential(ctx context.Context, req dnsCredentialRequest, current *model.DNSCredential) (*model.DNSCredential, error) {
	credential := &model.DNSCredential{Enabled: true}
	if current != nil {
		*credential = *current
	}
	if strings.TrimSpace(req.Name) != "" || current == nil {
		credential.Name = strings.TrimSpace(req.Name)
	}
	if req.Provider != "" || current == nil {
		if current != nil && req.Provider != "" && req.Provider != current.Provider && req.Config == nil {
			return nil, errors.New("changing DNS provider requires a new config")
		}
		credential.Provider = req.Provider
	}
	if req.Zones != nil {
		credential.Zones = append([]model.DNSCredentialZone(nil), req.Zones...)
	} else if current == nil && strings.TrimSpace(req.ZoneName) != "" {
		credential.Zones = []model.DNSCredentialZone{{ZoneName: req.ZoneName, ProviderZoneID: req.ZoneID}}
	}
	if req.Enabled != nil {
		credential.Enabled = *req.Enabled
	}
	if credential.Name == "" {
		return nil, errors.New("name required")
	}
	if len(credential.Zones) == 0 {
		return nil, errors.New("at least one DNS zone is required")
	}
	seenZones := map[string]bool{}
	for i := range credential.Zones {
		zone := &credential.Zones[i]
		zone.ZoneName = normalizeDomainName(zone.ZoneName)
		zone.ProviderZoneID = strings.TrimSpace(zone.ProviderZoneID)
		if !isDNSDomainName(zone.ZoneName) {
			return nil, fmt.Errorf("invalid DNS zone %q", zone.ZoneName)
		}
		key := zone.ZoneName + ":"
		if zone.ServerID != nil {
			if *zone.ServerID <= 0 {
				return nil, errors.New("invalid DNS zone server")
			}
			if _, err := s.store.GetServer(ctx, *zone.ServerID); err != nil {
				return nil, errors.New("DNS zone server is unavailable")
			}
			key += strconv.FormatInt(*zone.ServerID, 10)
		}
		if seenZones[key] {
			return nil, fmt.Errorf("duplicate DNS zone binding %s", zone.ZoneName)
		}
		seenZones[key] = true
		if credential.Provider == model.DNSProviderTencentESA && zone.ProviderZoneID == "" {
			return nil, fmt.Errorf("tencent ESA zone %s requires provider_zone_id", zone.ZoneName)
		}
	}
	credential.ZoneName = credential.Zones[0].ZoneName
	credential.ZoneID = credential.Zones[0].ProviderZoneID
	if req.Config != nil {
		if err := validateDNSProviderConfig(credential.Provider, req.Config); err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(req.Config)
		if err != nil {
			return nil, err
		}
		encrypted, err := security.EncryptSecret(s.sessionSecret, "dns-credential", string(encoded))
		if err != nil {
			return nil, err
		}
		credential.ConfigEncrypted = encrypted
		credential.Configured = true
		credential.VerifiedAt = nil
		credential.LastError = ""
	} else if current == nil {
		return nil, errors.New("config required")
	}
	if err := validateDNSProviderConfigName(credential.Provider); err != nil {
		return nil, err
	}
	return credential, nil
}

func credentialForDNSZone(credential model.DNSCredential, zone model.DNSCredentialZone) model.DNSCredential {
	credential.ZoneName = zone.ZoneName
	credential.ZoneID = zone.ProviderZoneID
	return credential
}

func selectDNSCredentialZone(credential model.DNSCredential, domain string, serverID int64) (*model.DNSCredentialZone, error) {
	domain = normalizeDomainName(strings.TrimPrefix(domain, "*."))
	bestScore := -1
	var best *model.DNSCredentialZone
	for i := range credential.Zones {
		zone := &credential.Zones[i]
		if domain != zone.ZoneName && !strings.HasSuffix(domain, "."+zone.ZoneName) {
			continue
		}
		if zone.ServerID != nil && (serverID <= 0 || *zone.ServerID != serverID) {
			continue
		}
		score := len(zone.ZoneName) * 10
		if zone.ServerID == nil {
			score++
		} else if *zone.ServerID == serverID && serverID > 0 {
			score += 2
		}
		if score > bestScore {
			bestScore, best = score, zone
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no configured DNS zone contains %s", domain)
	}
	return best, nil
}

func validateDNSProviderConfigName(provider model.DNSProvider) error {
	switch provider {
	case model.DNSProviderCloudflare, model.DNSProviderAliDNS, model.DNSProviderTencentDNS, model.DNSProviderTencentESA, model.DNSProviderHuaweiCloud:
		return nil
	default:
		return fmt.Errorf("unsupported DNS provider %q", provider)
	}
}

func (s *Server) verifyDNSCredential(w http.ResponseWriter, r *http.Request, id int64) {
	credential, err := s.store.GetDNSCredential(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	for _, zone := range credential.Zones {
		client, clientErr := s.dnsProviderClient(credentialForDNSZone(*credential, zone))
		if clientErr != nil {
			err = clientErr
			break
		}
		if clientErr = client.Verify(r.Context()); clientErr != nil {
			err = fmt.Errorf("%s: %w", zone.ZoneName, clientErr)
			break
		}
	}
	if err != nil {
		_ = s.store.SetDNSCredentialVerification(r.Context(), id, nil, err.Error())
		fail(w, fmt.Errorf("verify DNS credential: %w", err), 400)
		return
	}
	now := time.Now().UTC()
	if err := s.store.SetDNSCredentialVerification(r.Context(), id, &now, ""); err != nil {
		fail(w, err, 500)
		return
	}
	credential.VerifiedAt = &now
	credential.LastError = ""
	auditReq(s, r, "verify", "dns_credential", strconv.FormatInt(id, 10))
	write(w, 200, map[string]any{"dns_credential": credential})
}

func (s *Server) ensureDNSCredentialUnused(ctx context.Context, id int64) error {
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		return err
	}
	for _, inbound := range inbounds {
		if inbound.DNSCredentialID != nil && *inbound.DNSCredentialID == id {
			return fmt.Errorf("DNS credential is used by inbound %d", inbound.ID)
		}
	}
	certificates, err := s.store.ListCertificates(ctx)
	if err != nil {
		return err
	}
	for _, certificate := range certificates {
		if certificate.DNSCredentialID != nil && *certificate.DNSCredentialID == id {
			return fmt.Errorf("DNS credential is used by certificate %d", certificate.ID)
		}
	}
	ddnsRecords, err := s.store.ListProbeDDNS(ctx)
	if err != nil {
		return err
	}
	for _, record := range ddnsRecords {
		if record.DNSCredentialID != nil && *record.DNSCredentialID == id {
			return fmt.Errorf("DNS credential is used by probe DDNS %d", record.ID)
		}
	}
	return nil
}

func (s *Server) dnsRecords(w http.ResponseWriter, r *http.Request) {
	zoneID, err := dnsZoneIDFromRequest(r)
	if err != nil {
		fail(w, err, 400)
		return
	}
	zone, err := s.store.GetDNSCredentialZone(r.Context(), zoneID)
	if err != nil {
		fail(w, err, 404)
		return
	}
	credential, err := s.store.GetDNSCredential(r.Context(), zone.CredentialID)
	if err != nil {
		fail(w, err, 404)
		return
	}
	if !credential.Enabled {
		fail(w, errors.New("DNS credential is disabled"), 409)
		return
	}
	scopedCredential := credentialForDNSZone(*credential, *zone)
	client, err := s.dnsProviderClient(scopedCredential)
	if err != nil {
		fail(w, err, 400)
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := client.ListRecords(r.Context())
		if err != nil {
			fail(w, err, 502)
			return
		}
		metadata, err := s.store.ListDNSRecordMetadata(r.Context(), zoneID)
		if err != nil {
			fail(w, err, 500)
			return
		}
		for i := range items {
			items[i].CredentialZoneID = zoneID
			if local, ok := metadata[items[i].ID]; ok {
				items[i].Comment, items[i].ServerID, items[i].InboundID = local.Comment, local.ServerID, local.InboundID
			}
		}
		write(w, 200, map[string]any{"dns_records": items, "dns_zone": zone})
	case http.MethodPost, http.MethodPatch:
		var record model.DNSRecord
		if !decode(w, r, &record) {
			return
		}
		record.CredentialID = credential.ID
		record.CredentialZoneID = zoneID
		record.Line = strings.TrimSpace(record.Line)
		record.Comment = normalizeDNSComment(record.Comment)
		if err := validateDNSRecord(scopedCredential, record); err != nil {
			fail(w, err, 400)
			return
		}
		previousID := strings.TrimSpace(record.ID)
		saved, err := client.UpsertRecord(r.Context(), record)
		if err != nil {
			if saved.ID != "" {
				saved.CredentialZoneID, saved.ServerID, saved.InboundID = zoneID, record.ServerID, record.InboundID
				_ = s.store.UpsertDNSRecordMetadata(r.Context(), zoneID, saved)
			}
			fail(w, err, 502)
			return
		}
		saved.CredentialZoneID, saved.Comment, saved.ServerID, saved.InboundID = zoneID, record.Comment, record.ServerID, record.InboundID
		if err := s.store.UpsertDNSRecordMetadata(r.Context(), zoneID, saved); err != nil {
			fail(w, err, 500)
			return
		}
		if previousID != "" && saved.ID != previousID {
			_ = s.store.DeleteDNSRecordMetadata(r.Context(), zoneID, previousID)
		}
		auditReq(s, r, "upsert", "dns_record", saved.ID)
		write(w, 200, map[string]any{"dns_record": saved})
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			fail(w, errors.New("DNS record id required"), 400)
			return
		}
		if err := client.DeleteRecord(r.Context(), id); err != nil {
			fail(w, err, 502)
			return
		}
		if err := s.store.DeleteDNSRecordMetadata(r.Context(), zoneID, id); err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "delete", "dns_record", id)
		write(w, 200, map[string]any{"deleted": true})
	default:
		method(w)
	}
}

func (s *Server) invalidateDNSLineCache(credentialID int64) {
	s.dnsLineCacheMu.Lock()
	defer s.dnsLineCacheMu.Unlock()
	for key := range s.dnsLineCache {
		if key.credentialID == credentialID {
			delete(s.dnsLineCache, key)
		}
	}
}

func cloneDNSLineListResult(in dnsLineListResult) dnsLineListResult {
	out := in
	out.Lines = append([]model.DNSLineOption(nil), in.Lines...)
	return out
}

func (s *Server) dnsLines(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	var zoneID, credentialID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("dns_zone_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			fail(w, errors.New("invalid dns_zone_id"), 400)
			return
		}
		zoneID = id
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("dns_credential_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			fail(w, errors.New("invalid dns_credential_id"), 400)
			return
		}
		credentialID = id
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	refresh := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "1") || strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("refresh")), "true")
	result, status, err := s.listDNSLinesWithStatus(r.Context(), nil, zoneID, credentialID, domain, refresh)
	if err != nil {
		fail(w, err, status)
		return
	}
	write(w, 200, result)
}

func (s *Server) listDNSLines(ctx context.Context, principal *application.Principal, zoneID, credentialID int64, domain string, refresh bool) (dnsLineListResult, error) {
	result, _, err := s.listDNSLinesWithStatus(ctx, principal, zoneID, credentialID, domain, refresh)
	return result, err
}

func (s *Server) listDNSLinesWithStatus(ctx context.Context, principal *application.Principal, zoneID, credentialID int64, domain string, refresh bool) (dnsLineListResult, int, error) {
	if zoneID <= 0 && credentialID <= 0 {
		return dnsLineListResult{}, 400, errors.New("dns_zone_id or dns_credential_id required")
	}
	var credential *model.DNSCredential
	var zone *model.DNSCredentialZone
	var err error
	if zoneID > 0 {
		zone, err = s.store.GetDNSCredentialZone(ctx, zoneID)
		if err != nil {
			return dnsLineListResult{}, 404, err
		}
		if principal != nil && zone.ServerID != nil && !principal.AllowsInt64("server_ids", *zone.ServerID) {
			return dnsLineListResult{}, 403, errors.New("not authorized")
		}
		credential, err = s.store.GetDNSCredential(ctx, zone.CredentialID)
		if err != nil {
			return dnsLineListResult{}, 404, err
		}
	} else {
		credential, err = s.store.GetDNSCredential(ctx, credentialID)
		if err != nil {
			return dnsLineListResult{}, 404, err
		}
		normalizedDomain := normalizeDomainName(domain)
		if normalizedDomain != "" {
			if matched, matchErr := selectDNSCredentialZone(*credential, normalizedDomain, 0); matchErr == nil {
				if principal == nil || matched.ServerID == nil || principal.AllowsInt64("server_ids", *matched.ServerID) {
					zone = matched
				}
			}
		}
		if zone == nil {
			for i := range credential.Zones {
				candidate := &credential.Zones[i]
				if principal != nil && candidate.ServerID != nil && !principal.AllowsInt64("server_ids", *candidate.ServerID) {
					continue
				}
				zone = candidate
				if candidate.ServerID == nil {
					break
				}
			}
		}
		if zone == nil && len(credential.Zones) > 0 && principal != nil {
			return dnsLineListResult{}, 403, errors.New("not authorized")
		}
	}
	if !credential.Enabled {
		return dnsLineListResult{}, 409, errors.New("DNS credential is disabled")
	}
	if !model.DNSProviderSupportsLines(credential.Provider) {
		return dnsLineListResult{
			Provider:  string(credential.Provider),
			Supported: false,
			Source:    "unsupported",
			Lines:     []model.DNSLineOption{},
		}, 200, nil
	}
	scopedCredential := *credential
	if zone != nil {
		scopedCredential = credentialForDNSZone(*credential, *zone)
	}
	cacheKey := dnsLineCacheKey{credentialID: credential.ID, zoneName: normalizeDomainName(scopedCredential.ZoneName)}
	if !refresh {
		s.dnsLineCacheMu.Lock()
		entry, ok := s.dnsLineCache[cacheKey]
		s.dnsLineCacheMu.Unlock()
		if ok && time.Now().Before(entry.expiresAt) {
			return cloneDNSLineListResult(entry.result), 200, nil
		}
	}
	client, err := s.dnsProviderClient(scopedCredential)
	if err != nil {
		return dnsLineListResult{
			Provider:  string(credential.Provider),
			Supported: true,
			Source:    "preset",
			Warning:   "无法初始化域名服务客户端，当前仅显示常用预设线路",
			Lines:     dnsPresetLinesForProvider(credential.Provider),
		}, 200, nil
	}
	lineClient, ok := client.(dnsLineProvider)
	if !ok {
		return dnsLineListResult{
			Provider:  string(credential.Provider),
			Supported: false,
			Source:    "unsupported",
			Lines:     []model.DNSLineOption{},
		}, 200, nil
	}
	result, err := lineClient.ListLines(ctx)
	if err != nil {
		return dnsLineListResult{}, 502, err
	}
	if result.Source == "live" {
		s.dnsLineCacheMu.Lock()
		if s.dnsLineCache == nil {
			s.dnsLineCache = make(map[dnsLineCacheKey]dnsLineCacheEntry)
		}
		if len(s.dnsLineCache) >= 128 {
			now := time.Now()
			for key, entry := range s.dnsLineCache {
				if !now.Before(entry.expiresAt) {
					delete(s.dnsLineCache, key)
				}
			}
			if len(s.dnsLineCache) >= 128 {
				clear(s.dnsLineCache)
			}
		}
		s.dnsLineCache[cacheKey] = dnsLineCacheEntry{result: cloneDNSLineListResult(result), expiresAt: time.Now().Add(dnsLineCacheTTL)}
		s.dnsLineCacheMu.Unlock()
	}
	return result, 200, nil
}

func dnsZoneIDFromRequest(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("dns_zone_id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("dns_zone_id required")
	}
	return id, nil
}

func validateDNSRecord(credential model.DNSCredential, record model.DNSRecord) error {
	recordType := strings.ToUpper(strings.TrimSpace(record.Type))
	switch recordType {
	case "A", "AAAA", "CNAME", "TXT":
	default:
		return fmt.Errorf("unsupported DNS record type %q", record.Type)
	}
	if _, err := relativeDNSName(record.Name, credential.ZoneName); err != nil {
		return err
	}
	if strings.TrimSpace(record.Content) == "" {
		return errors.New("DNS record content required")
	}
	if len([]rune(record.Comment)) > 100 {
		return errors.New("DNS record comment must not exceed 100 characters")
	}
	if record.Proxied && credential.Provider != model.DNSProviderCloudflare {
		return errors.New("DNS proxy is only supported by Cloudflare")
	}
	if err := validateProviderDNSLine(credential.Provider, record.Line); err != nil {
		return err
	}
	return nil
}

func normalizeDNSComment(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 100 {
		value = string(runes[:100])
	}
	return value
}

func (s *Server) dnsSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req struct {
		InboundID int64 `json:"inbound_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	inbounds, err := s.store.ListInbounds(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	if req.InboundID > 0 {
		filtered := inbounds[:0]
		for _, inbound := range inbounds {
			if inbound.ID == req.InboundID {
				filtered = append(filtered, inbound)
			}
		}
		if len(filtered) == 0 {
			fail(w, sql.ErrNoRows, 404)
			return
		}
		inbounds = filtered
	}
	items, err := s.syncDNSInbounds(r.Context(), servers, inbounds)
	if err != nil {
		fail(w, err, 502)
		return
	}
	auditReq(s, r, "sync", "dns", strconv.FormatInt(req.InboundID, 10))
	write(w, 200, map[string]any{"items": items, "success_count": len(items)})
}

type dnsRecordTarget struct {
	Type    string
	Content string
}

type dnsSyncResult struct {
	InboundID int64  `json:"inbound_id"`
	Domain    string `json:"domain"`
	Status    string `json:"status"`
}

func dnsInboundTargets(server model.Server, inbound model.Inbound) ([]dnsRecordTarget, error) {
	target := strings.TrimSpace(inbound.ExternalIP)
	if target != "" {
		if ip := net.ParseIP(strings.Trim(target, "[]")); ip == nil {
			if !isDNSDomainName(target) {
				return nil, errors.New("custom DNS target must be an IP address or domain")
			}
			return nil, errors.New("自定义入口域名无法验证监听家族对应的 A/AAAA；请改用自定义 IP，或关闭该入口的 DNS 同步")
		}
	}
	ipv4, ipv6 := strings.TrimSpace(server.PublicIPv4), core.ServerEntryIPv6(server)
	if target != "" {
		ip := net.ParseIP(strings.Trim(target, "[]"))
		if ip.To4() != nil {
			ipv4, ipv6 = ip.String(), ""
		} else {
			ipv4, ipv6 = "", ip.String()
		}
	}
	mode := strings.ToLower(strings.TrimSpace(inbound.DNSRecordTypes))
	if mode == "" || mode == "auto" {
		switch inbound.EntryIPMode {
		case model.EntryIPModeIPv6:
			mode = "aaaa"
		case model.EntryIPModeIPv4:
			mode = "a"
		default:
			if ipv4 != "" {
				mode = "a"
			} else {
				mode = "aaaa"
			}
		}
	}
	listenIP := core.EffectiveListenIP(server, inbound.ListenIP)
	var out []dnsRecordTarget
	if (mode == "a" || mode == "both") && core.ListenIPSupportsFamily(listenIP, "ipv4") && net.ParseIP(ipv4) != nil && net.ParseIP(ipv4).To4() != nil {
		out = append(out, dnsRecordTarget{Type: "A", Content: ipv4})
	}
	if (mode == "aaaa" || mode == "both") && core.ListenIPSupportsFamily(listenIP, "ipv6") && net.ParseIP(strings.Trim(ipv6, "[]")) != nil && net.ParseIP(strings.Trim(ipv6, "[]")).To4() == nil {
		out = append(out, dnsRecordTarget{Type: "AAAA", Content: strings.Trim(ipv6, "[]")})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("server %d has no address for DNS record mode %s", server.ID, mode)
	}
	return out, nil
}

func (s *Server) syncDNSInbounds(ctx context.Context, servers []model.Server, inbounds []model.Inbound) ([]dnsSyncResult, error) {
	familySplitInbounds, err := s.familySplitInboundIDs(ctx)
	if err != nil {
		return nil, err
	}
	serverByID := make(map[int64]model.Server, len(servers))
	for _, server := range servers {
		serverByID[server.ID] = server
	}
	credentials, err := s.store.ListDNSCredentials(ctx)
	if err != nil {
		return nil, err
	}
	credentialByID := make(map[int64]model.DNSCredential, len(credentials))
	for _, credential := range credentials {
		credentialByID[credential.ID] = credential
	}
	results := make([]dnsSyncResult, 0)
	for _, inbound := range inbounds {
		if !inbound.Enabled || !inbound.DNSSyncEnabled {
			continue
		}
		if familySplitInbounds[inbound.ID] {
			mode := strings.ToLower(strings.TrimSpace(inbound.DNSRecordTypes))
			if mode == "" || mode == "auto" {
				inbound.DNSRecordTypes = "both"
			}
		}
		status, syncErr := s.syncDNSInbound(ctx, serverByID, credentialByID, inbound)
		now := time.Now().UTC()
		if syncErr != nil {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			_ = s.store.UpdateInboundDNSSyncResult(ctx, inbound.ID, "同步失败", syncErr.Error(), nil)
			serverName := ""
			if server, ok := serverByID[inbound.ServerID]; ok {
				serverName = server.Name
			}
			s.notifyDNSSyncFailure(ctx, inbound, serverName, syncErr)
			return results, fmt.Errorf("DNS sync for inbound %d: %w", inbound.ID, syncErr)
		}
		if err := s.store.UpdateInboundDNSSyncResult(ctx, inbound.ID, status, "", &now); err != nil {
			return results, err
		}
		results = append(results, dnsSyncResult{InboundID: inbound.ID, Domain: normalizeDomainName(inbound.DNSDomain), Status: status})
	}
	return results, nil
}

func (s *Server) familySplitInboundIDs(ctx context.Context) (map[int64]bool, error) {
	paths, err := s.store.ListProxyPaths(ctx)
	if err != nil {
		return nil, err
	}
	pathInbound := make(map[int64]int64, len(paths))
	for _, path := range paths {
		pathInbound[path.ID] = path.InboundID
	}
	rules, err := s.store.ListRoutingRules(ctx)
	if err != nil {
		return nil, err
	}
	result := map[int64]bool{}
	for _, rule := range rules {
		if rule.Enabled && rule.Action == model.RouteActionFamilySplit && rule.ProxyPathID != nil {
			if inboundID := pathInbound[*rule.ProxyPathID]; inboundID > 0 {
				result[inboundID] = true
			}
		}
	}
	return result, nil
}

func (s *Server) syncDNSInbound(ctx context.Context, servers map[int64]model.Server, credentials map[int64]model.DNSCredential, inbound model.Inbound) (string, error) {
	if inbound.DNSCredentialID == nil {
		return "", errors.New("DNS credential is not selected")
	}
	credential, ok := credentials[*inbound.DNSCredentialID]
	if !ok || !credential.Enabled {
		return "", errors.New("DNS credential is unavailable")
	}
	if credential.VerifiedAt == nil {
		return "", errors.New("DNS credential is not verified")
	}
	if inbound.DNSProxyEnabled && credential.Provider != model.DNSProviderCloudflare {
		return "", errors.New("DNS proxy is only supported by Cloudflare")
	}
	server, ok := servers[inbound.ServerID]
	if !ok {
		return "", errors.New("inbound server not found")
	}
	targets, err := dnsInboundTargets(server, inbound)
	if err != nil {
		return "", err
	}
	domain := normalizeDomainName(inbound.DNSDomain)
	if owner, err := s.store.ProbeDDNSByDomain(ctx, inbound.ServerID, domain); err == nil && owner.ID > 0 {
		return "由拨测 DDNS 维护", nil
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	zone, err := selectDNSCredentialZone(credential, domain, inbound.ServerID)
	if err != nil {
		return "", err
	}
	credential = credentialForDNSZone(credential, *zone)
	client, err := s.dnsProviderClient(credential)
	if err != nil {
		return "", err
	}
	return s.publishDNSTargets(ctx, client, dnsPublishOptions{
		CredentialID: credential.ID,
		Provider:     credential.Provider,
		Zone:         *zone,
		Domain:       domain,
		Proxied:      inbound.DNSProxyEnabled,
		Comment:      normalizeDNSComment(fmt.Sprintf("OBoard: 入口 %s / 服务器 %s", inbound.Name, server.Name)),
		ServerID:     &inbound.ServerID,
		InboundID:    &inbound.ID,
	}, targets)
}

type dnsPublishOptions struct {
	CredentialID int64
	Provider     model.DNSProvider
	Zone         model.DNSCredentialZone
	Domain       string
	Line         string
	Proxied      bool
	Comment      string
	ServerID     *int64
	InboundID    *int64
	DDNSOwnerID  *int64
}

func (s *Server) publishDNSTargets(ctx context.Context, client dnsProviderClient, opts dnsPublishOptions, targets []dnsRecordTarget) (string, error) {
	domain := normalizeDomainName(opts.Domain)
	supportsLines := model.DNSProviderSupportsLines(opts.Provider)
	targetLine := ""
	if supportsLines {
		targetLine = model.NormalizeDNSLine(opts.Provider, opts.Line)
	}
	records, err := listDNSRecordsForDomain(ctx, client, domain)
	if err != nil {
		return "", err
	}
	metadata, err := s.store.ListDNSRecordMetadata(ctx, opts.Zone.ID)
	if err != nil {
		return "", err
	}
	owner := opts.DDNSOwnerID
	existing := map[string]model.DNSRecord{}
	for _, record := range records {
		if local, ok := metadata[record.ID]; ok {
			record.Comment, record.ServerID, record.InboundID = local.Comment, local.ServerID, local.InboundID
		}
		record.ProbeDDNSID = metadata[record.ID].ProbeDDNSID
		if owner != nil {
			if record.ProbeDDNSID == nil || *record.ProbeDDNSID != *owner {
				if record.ProbeDDNSID == nil && normalizeDomainName(record.Name) == domain && strings.HasPrefix(record.Comment, "OBoard: DDNS ") {
					if !supportsLines || dnsRecordMatchesLine(opts.Provider, record, targetLine) {
						return "", errors.New("该域名存在归属不明确的旧 DDNS 解析，请先在域名解析中核对并清理，未更新解析")
					}
				}
				continue
			}
		} else {
			if supportsLines && !dnsRecordMatchesLine(opts.Provider, record, targetLine) {
				continue
			}
			if record.ProbeDDNSID != nil || strings.HasPrefix(record.Comment, "OBoard: DDNS ") {
				if normalizeDomainName(record.Name) == domain {
					return "由拨测 DDNS 维护", nil
				}
				continue
			}
		}
		if normalizeDomainName(record.Name) == domain {
			recordType := strings.ToUpper(record.Type)
			if recordType != "A" && recordType != "AAAA" && recordType != "CNAME" {
				continue
			}
			if _, duplicate := existing[recordType]; duplicate {
				return "", fmt.Errorf("DDNS 域名 %s 存在多条 %s 记录，请在 DNS 服务商处确认并保留唯一记录后重试", domain, recordType)
			}
			existing[recordType] = record
		}
	}
	desired := map[string]bool{}
	actions := make([]string, 0, len(targets))
	for _, target := range targets {
		desired[target.Type] = true
		old, found := existing[target.Type]
		record := old
		record.CredentialID = opts.CredentialID
		record.Name = domain
		record.Type = target.Type
		record.Content = target.Content
		record.Line = targetLine
		record.TTL = 300
		record.Proxied = opts.Proxied
		record.CredentialZoneID = opts.Zone.ID
		record.Comment = opts.Comment
		record.ServerID = opts.ServerID
		record.InboundID = opts.InboundID
		record.ProbeDDNSID = owner
		sameLine := !supportsLines || !found || dnsRecordMatchesLine(opts.Provider, old, targetLine)
		if found && strings.EqualFold(strings.TrimSuffix(old.Content, "."), strings.TrimSuffix(target.Content, ".")) && old.Proxied == opts.Proxied && old.Comment == record.Comment && sameLine {
			actions = append(actions, target.Type+" 无变化")
			continue
		}
		previousID := old.ID
		saved, err := client.UpsertRecord(ctx, record)
		if err != nil {
			if saved.ID != "" {
				saved.ProbeDDNSID = owner
				saved.CredentialZoneID, saved.ServerID, saved.InboundID = opts.Zone.ID, record.ServerID, record.InboundID
				_ = s.store.UpsertDNSRecordMetadata(ctx, opts.Zone.ID, saved)
			}
			return "", err
		}
		saved.ProbeDDNSID = owner
		saved.CredentialZoneID, saved.Comment, saved.ServerID, saved.InboundID = opts.Zone.ID, record.Comment, record.ServerID, record.InboundID
		if err := s.store.UpsertDNSRecordMetadata(ctx, opts.Zone.ID, saved); err != nil {
			return "", err
		}
		if previousID != "" && saved.ID != previousID {
			_ = s.store.DeleteDNSRecordMetadata(ctx, opts.Zone.ID, previousID)
		}
		if previousID == "" {
			actions = append(actions, target.Type+" 已新建")
		} else {
			actions = append(actions, target.Type+" 已更新")
		}
	}
	for _, recordType := range []string{"A", "AAAA", "CNAME"} {
		if record, found := existing[recordType]; found && !desired[recordType] {
			if err := client.DeleteRecord(ctx, record.ID); err != nil {
				return "", err
			}
			if err := s.store.DeleteDNSRecordMetadata(ctx, opts.Zone.ID, record.ID); err != nil {
				return "", err
			}
			actions = append(actions, recordType+" 已删除")
		}
	}
	sort.Strings(actions)
	return strings.Join(actions, "，"), nil
}

func dnsRecordMatchesLine(provider model.DNSProvider, record model.DNSRecord, targetLine string) bool {
	if model.NormalizeDNSLine(provider, record.Line) == targetLine {
		return true
	}
	if provider == model.DNSProviderTencentDNS && record.LineID != "" && record.LineID == targetLine {
		return true
	}
	return false
}

func inboundDNSIdentityChanged(current, inbound model.Inbound) bool {
	return normalizeDomainName(current.DNSDomain) != normalizeDomainName(inbound.DNSDomain) ||
		inboundDNSCredentialID(current) != inboundDNSCredentialID(inbound) ||
		current.DNSSyncEnabled != inbound.DNSSyncEnabled ||
		current.DNSRecordTypes != inbound.DNSRecordTypes ||
		current.DNSProxyEnabled != inbound.DNSProxyEnabled ||
		current.EntryIPMode != inbound.EntryIPMode ||
		current.ExternalIP != inbound.ExternalIP ||
		current.ServerID != inbound.ServerID
}

func (s *Server) deleteStaleInboundDNS(ctx context.Context, current *model.Inbound, inbound model.Inbound) error {
	if current == nil || !current.DNSSyncEnabled || (inbound.DNSSyncEnabled && !inboundDNSIdentityChanged(*current, inbound)) {
		return nil
	}
	return s.deleteDNSInboundRecords(ctx, *current)
}

func (s *Server) syncInboundDNSIfChanged(ctx context.Context, current *model.Inbound, inbound model.Inbound) error {
	if current == nil || !inbound.DNSSyncEnabled || inbound.ID <= 0 || !inboundDNSIdentityChanged(*current, inbound) {
		return nil
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return err
	}
	_, err = s.syncDNSInbounds(ctx, servers, []model.Inbound{inbound})
	return err
}

func (s *Server) applyInboundDomainSideEffects(ctx context.Context, current *model.Inbound, inbound *model.Inbound) error {
	if inbound == nil {
		return errors.New("inbound required")
	}
	followInboundCertificateDomain(inbound, current)
	if err := s.clearStaleInboundCertificateBinding(ctx, inbound); err != nil {
		return err
	}
	return s.rematchInboundCertificateIfCovered(ctx, inbound)
}

func (s *Server) deleteDNSInboundRecords(ctx context.Context, inbound model.Inbound) error {
	if !inbound.DNSSyncEnabled || inbound.DNSCredentialID == nil || !isDNSDomainName(inbound.DNSDomain) {
		return nil
	}
	credential, err := s.store.GetDNSCredential(ctx, *inbound.DNSCredentialID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	zone, err := selectDNSCredentialZone(*credential, inbound.DNSDomain, inbound.ServerID)
	if err != nil {
		return err
	}
	client, err := s.dnsProviderClient(credentialForDNSZone(*credential, *zone))
	if err != nil {
		return err
	}
	records, err := client.ListRecords(ctx)
	if err != nil {
		return err
	}
	metadata, err := s.store.ListDNSRecordMetadata(ctx, zone.ID)
	if err != nil {
		return err
	}
	domain := normalizeDomainName(inbound.DNSDomain)
	for _, record := range records {
		if metadata[record.ID].ProbeDDNSID != nil || strings.HasPrefix(record.Comment, "OBoard: DDNS ") || strings.HasPrefix(metadata[record.ID].Comment, "OBoard: DDNS ") {
			continue
		}

		if normalizeDomainName(record.Name) != domain {
			continue
		}
		if model.DNSProviderSupportsLines(credential.Provider) && !model.IsDefaultDNSLine(credential.Provider, record.Line) {
			continue
		}
		switch strings.ToUpper(record.Type) {
		case "A", "AAAA", "CNAME":
			if err := client.DeleteRecord(ctx, record.ID); err != nil {
				return err
			}
			if err := s.store.DeleteDNSRecordMetadata(ctx, zone.ID, record.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) StartDNSDDNS(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	s.runDNSDDNS(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDNSDDNS(ctx)
		}
	}
}

func (s *Server) runDNSDDNS(ctx context.Context) {
	s.dnsDDNSMu.Lock()
	defer s.dnsDDNSMu.Unlock()
	records, err := s.store.ListProbeDDNS(ctx)
	if err != nil {
		log.Printf("dns ddns: list records: %v", err)
		return
	}
	now := time.Now()
	if s.dnsDDNSNext == nil {
		s.dnsDDNSNext = make(map[int64]time.Time)
	}
	for _, record := range records {
		if !record.Enabled {
			continue
		}
		claimed, err := s.store.ClaimProbeDDNS(ctx, record, now)
		if err != nil {
			log.Printf("dns ddns: claim record=%d error=%v", record.ID, err)
			continue
		}
		if !claimed {
			continue
		}
		if err := s.syncProbeDDNS(ctx, record); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("dns ddns: record=%d error=%v", record.ID, err)
		}
	}
}
