package application

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

type PlanResult struct {
	Kind               string           `json:"kind"`
	Valid              bool             `json:"valid"`
	Warnings           []string         `json:"warnings"`
	Candidates         []map[string]any `json:"candidates"`
	SuggestedChangeset map[string]any   `json:"suggested_changeset,omitempty"`
}

func (s *Service) PlanServerOnboarding(ctx context.Context, principal Principal, raw json.RawMessage) (PlanResult, error) {
	var input struct {
		Name                        string                   `json:"name"`
		RegionCode                  string                   `json:"region_code"`
		IPStack                     string                   `json:"ip_stack"`
		EntryAddress                string                   `json:"entry_address"`
		EntryIPMode                 string                   `json:"entry_ip_mode"`
		PortRangeStart              int                      `json:"port_range_start"`
		PortRangeEnd                int                      `json:"port_range_end"`
		InternalPortRangeStart      int                      `json:"internal_port_range_start"`
		InternalPortRangeEnd        int                      `json:"internal_port_range_end"`
		ServiceStartAt              string                   `json:"service_start_at"`
		ExpiresAt                   string                   `json:"expires_at"`
		ExpiryLongTerm              bool                     `json:"expiry_long_term"`
		AutoRenewEnabled            *bool                    `json:"auto_renew_enabled"`
		RenewalCycle                model.ServerRenewalCycle `json:"renewal_cycle"`
		BillingPrice                *float64                 `json:"billing_price,omitempty"`
		BillingCurrency             string                   `json:"billing_currency,omitempty"`
		LatencyProbeEnabled         *bool                    `json:"latency_probe_enabled"`
		LatencyProbeMode            model.LatencyProbeMode   `json:"latency_probe_mode"`
		LatencyProbePublicTarget    model.ConnectivityTarget `json:"latency_probe_public_target"`
		LatencyProbeIntervalSeconds int                      `json:"latency_probe_interval_seconds"`
		LatencyProbeSampleCount     int                      `json:"latency_probe_sample_count"`
		LatencyProbeMaxTargets      int                      `json:"latency_probe_max_targets"`
	}
	if err := strictUnmarshal(raw, &input); err != nil {
		return PlanResult{}, err
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" {
		return PlanResult{
			Kind:     "server_onboarding",
			Valid:    false,
			Warnings: []string{`必须提供 name，例如 {"name":"SJC"}。同名已存在时会规划 servers.enrollment.issue 重签发，而不是再创建一条服务器`},
		}, nil
	}
	servers, err := s.ListServers(ctx, principal)
	if err != nil {
		return PlanResult{}, err
	}
	existing := make([]ServerDTO, 0)
	for _, server := range servers {
		if strings.EqualFold(strings.TrimSpace(server.Name), input.Name) {
			existing = append(existing, server)
		}
	}
	if len(existing) > 0 {
		labels := make([]string, 0, len(existing))
		candidates := make([]map[string]any, 0, len(existing))
		var suggested map[string]any
		for _, server := range existing {
			label := fmt.Sprintf("%s#%d", server.Name, server.ID)
			labels = append(labels, label)
			changeset := map[string]any{
				"base_revisions": map[string]string{},
				"operation":      map[string]any{"capability": "servers.enrollment.issue", "input": map[string]any{"server_id": server.ID}},
			}
			if suggested == nil {
				suggested = changeset
			}
			candidates = append(candidates, map[string]any{
				"action": "reissue_enrollment", "server_id": server.ID, "name": server.Name,
				"label": label, "agent_connected": server.AgentConnected,
				"requires_external_install": true, "suggested_changeset": changeset,
			})
		}
		return PlanResult{
			Kind: "server_onboarding", Valid: true,
			Warnings:           []string{fmt.Sprintf("服务器名称已存在（%s）。请重签发接入令牌或先删除重复记录，不要再次创建", strings.Join(labels, ", "))},
			Candidates:         candidates,
			SuggestedChangeset: suggested,
		}, nil
	}
	if input.AutoRenewEnabled == nil {
		return PlanResult{Kind: "server_onboarding", Valid: false, Warnings: []string{"必须明确提供 auto_renew_enabled；新服务器默认开启自动续期。"}}, nil
	}
	if *input.AutoRenewEnabled && input.RenewalCycle != model.ServerRenewalCycleMonthly && input.RenewalCycle != model.ServerRenewalCycleQuarterly && input.RenewalCycle != model.ServerRenewalCycleSemiannual && input.RenewalCycle != model.ServerRenewalCycleAnnual {
		return PlanResult{Kind: "server_onboarding", Valid: false, Warnings: []string{"开启自动续期时必须明确提供 renewal_cycle：monthly、quarterly、semiannual 或 annual。"}}, nil
	}
	if input.IPStack == "" {
		input.IPStack = string(model.IPStackAuto)
	}
	trimmedEntryAddress := strings.TrimSpace(input.EntryAddress)
	normalizedEntryMode := strings.ToLower(strings.TrimSpace(input.EntryIPMode))
	if normalizedEntryMode == "" {
		normalizedEntryMode = string(model.EntryIPModeAuto)
	}
	switch model.EntryIPMode(normalizedEntryMode) {
	case model.EntryIPModeAuto, model.EntryIPModeIPv4, model.EntryIPModeIPv6, model.EntryIPModeCustom:
	case model.EntryIPModeDDNS:
		return PlanResult{
			Kind:     "server_onboarding",
			Valid:    false,
			Warnings: []string{"新服务器还没有 DDNS 记录：先以 entry_ip_mode=auto 接入，在 probe_ddns.save 创建该服务器的 DDNS 记录后，再用 servers.update 设置 entry_ip_mode=ddns 与 entry_ddns_record_id"},
		}, nil
	default:
		return PlanResult{
			Kind:     "server_onboarding",
			Valid:    false,
			Warnings: []string{fmt.Sprintf("entry_ip_mode %q 无效", input.EntryIPMode)},
		}, nil
	}
	if trimmedEntryAddress != "" && model.EntryIPMode(normalizedEntryMode) != model.EntryIPModeCustom {
		return PlanResult{
			Kind:     "server_onboarding",
			Valid:    false,
			Warnings: []string{"自定义入口需将入口策略设为自定义：已填写 entry_address 但 entry_ip_mode 为 " + normalizedEntryMode + "，自动模式会忽略该地址，请将 entry_ip_mode 设为 custom"},
		}, nil
	}
	if model.EntryIPMode(normalizedEntryMode) == model.EntryIPModeCustom && trimmedEntryAddress == "" {
		return PlanResult{
			Kind:     "server_onboarding",
			Valid:    false,
			Warnings: []string{"custom entry address required：entry_ip_mode 为 custom 时必须提供 entry_address"},
		}, nil
	}
	if trimmedEntryAddress != "" {
		if err := core.ValidateSafeHost(trimmedEntryAddress); err != nil {
			return PlanResult{
				Kind:     "server_onboarding",
				Valid:    false,
				Warnings: []string{fmt.Sprintf("entry_address: %v", err)},
			}, nil
		}
	}
	latencyEnabled := true
	if input.LatencyProbeEnabled != nil {
		latencyEnabled = *input.LatencyProbeEnabled
	}
	if input.LatencyProbeMode == "" {
		input.LatencyProbeMode = model.LatencyProbeModeTCP
	}
	if input.LatencyProbePublicTarget == "" {
		input.LatencyProbePublicTarget = model.ConnectivityProbeTargetAuto
	}
	if input.LatencyProbeIntervalSeconds == 0 {
		input.LatencyProbeIntervalSeconds = 120
	}
	if input.LatencyProbeSampleCount == 0 {
		input.LatencyProbeSampleCount = 3
	}
	if input.LatencyProbeMaxTargets == 0 {
		input.LatencyProbeMaxTargets = 64
	}
	publicStart, publicEnd := core.DefaultPublicPortRangeStart, core.DefaultPublicPortRangeEnd
	if input.PortRangeStart > 0 {
		publicStart = input.PortRangeStart
	}
	if input.PortRangeEnd > 0 {
		publicEnd = input.PortRangeEnd
	}
	internalStart, internalEnd := core.DefaultInternalPortRangeStart, core.DefaultInternalPortRangeEnd
	if input.InternalPortRangeStart > 0 {
		internalStart = input.InternalPortRangeStart
	}
	if input.InternalPortRangeEnd > 0 {
		internalEnd = input.InternalPortRangeEnd
	}
	server := map[string]any{
		"name": input.Name, "region_code": strings.ToUpper(strings.TrimSpace(input.RegionCode)), "ip_stack": input.IPStack,
		"auto_renew_enabled":    *input.AutoRenewEnabled,
		"latency_probe_enabled": latencyEnabled, "latency_probe_mode": input.LatencyProbeMode, "latency_probe_public_target": input.LatencyProbePublicTarget,
		"latency_probe_interval_seconds": input.LatencyProbeIntervalSeconds, "latency_probe_sample_count": input.LatencyProbeSampleCount,
		"latency_probe_max_targets": input.LatencyProbeMaxTargets,
		"listen_ip":                 "0.0.0.0", "port_range_start": publicStart, "port_range_end": publicEnd,
		"internal_port_range_start": internalStart, "internal_port_range_end": internalEnd,
	}
	if *input.AutoRenewEnabled {
		server["renewal_cycle"] = input.RenewalCycle
	} else if input.RenewalCycle != "" {
		server["renewal_cycle"] = input.RenewalCycle
	}
	if strings.TrimSpace(input.EntryIPMode) != "" {
		server["entry_ip_mode"] = normalizedEntryMode
	}
	if trimmedEntryAddress != "" {
		server["entry_address"] = trimmedEntryAddress
	}
	if start := strings.TrimSpace(input.ServiceStartAt); start != "" {
		server["service_start_at"] = start
	}
	if expires := strings.TrimSpace(input.ExpiresAt); expires != "" {
		server["expires_at"] = expires
	}
	if input.ExpiryLongTerm {
		server["expiry_long_term"] = true
	}
	if input.BillingPrice != nil {
		normalizedPrice, err := model.NormalizeBillingPrice(input.BillingPrice)
		if err != nil {
			return PlanResult{Kind: "server_onboarding", Valid: false, Warnings: []string{err.Error()}}, nil
		}
		server["billing_price"] = *normalizedPrice
	}
	if strings.TrimSpace(input.BillingCurrency) != "" {
		normalizedCurrency, err := model.NormalizeBillingCurrency(input.BillingCurrency)
		if err != nil {
			return PlanResult{Kind: "server_onboarding", Valid: false, Warnings: []string{err.Error()}}, nil
		}
		server["billing_currency"] = normalizedCurrency
	}
	suggested := map[string]any{
		"base_revisions": map[string]string{},
		"operation":      map[string]any{"capability": "servers.onboard", "input": map[string]any{"server": server, "issue_enrollment_token": true}},
	}
	return PlanResult{Kind: "server_onboarding", Valid: true, Warnings: []string{}, Candidates: []map[string]any{{"action": "create", "server": server, "requires_external_install": true, "suggested_changeset": suggested}}, SuggestedChangeset: suggested}, nil
}

func (s *Service) PlanProxyPath(ctx context.Context, principal Principal, raw json.RawMessage) (PlanResult, error) {
	var input struct {
		EntryServerID         int64    `json:"entry_server_id"`
		ExitRegion            string   `json:"exit_region"`
		PreferredRelayRegions []string `json:"preferred_relay_regions"`
		MaxHops               int      `json:"max_hops"`
		AvoidServerIDs        []int64  `json:"avoid_server_ids"`
		Objective             string   `json:"objective"`
	}
	if err := strictUnmarshal(raw, &input); err != nil {
		return PlanResult{}, err
	}
	if input.EntryServerID <= 0 || !principal.AllowsInt64("server_ids", input.EntryServerID) {
		return PlanResult{}, errors.New("authorized entry_server_id is required")
	}
	if input.MaxHops == 0 {
		input.MaxHops = 3
	}
	if input.MaxHops < 1 || input.MaxHops > 5 {
		return PlanResult{}, errors.New("max_hops must be between 1 and 5")
	}
	rawServers, err := s.store.ListServers(ctx)
	if err != nil {
		return PlanResult{}, err
	}
	serverDTOs, err := s.ListServers(ctx, principal)
	if err != nil {
		return PlanResult{}, err
	}
	rawByID := make(map[int64]model.Server, len(rawServers))
	for _, srv := range rawServers {
		rawByID[srv.ID] = srv
	}
	var entryNode proxyPlanNode
	entryFound := false
	pool := make([]proxyPlanNode, 0, len(serverDTOs))
	for _, dto := range serverDTOs {
		rawSrv, ok := rawByID[dto.ID]
		if !ok {
			continue
		}
		if dto.ID == input.EntryServerID {
			entryNode = proxyPlanNode{model: rawSrv, dto: dto}
			entryFound = true
			continue
		}
		if rawSrv.Status != model.ServerOnline || slices.Contains(input.AvoidServerIDs, dto.ID) {
			continue
		}
		pool = append(pool, proxyPlanNode{model: rawSrv, dto: dto})
	}
	if !entryFound {
		return PlanResult{}, sql.ErrNoRows
	}
	if entryNode.model.Status != model.ServerOnline {
		return PlanResult{
			Kind:       "proxy_path",
			Valid:      false,
			Warnings:   []string{"入口服务器当前不在线，无法规划可用代理拓扑"},
			Candidates: []map[string]any{},
		}, nil
	}
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		return PlanResult{}, err
	}
	existingPaths, err := s.store.ListProxyPaths(ctx)
	if err != nil {
		return PlanResult{}, err
	}
	activePathsByInbound := map[int64]int{}
	for _, path := range existingPaths {
		if path.Enabled && path.InboundID > 0 {
			activePathsByInbound[path.InboundID]++
		}
	}
	entryInbounds := make([]model.Inbound, 0)
	skippedSingleIdentity := 0
	for _, inbound := range inbounds {
		if inbound.ServerID != input.EntryServerID || !inbound.Enabled {
			continue
		}
		if activePathsByInbound[inbound.ID] > 0 && !core.InboundSupportsMultipleIdentities(inbound) {
			skippedSingleIdentity++
			continue
		}
		entryInbounds = append(entryInbounds, inbound)
	}
	sort.Slice(entryInbounds, func(i, j int) bool { return entryInbounds[i].ID < entryInbounds[j].ID })

	exitRegion := strings.ToUpper(strings.TrimSpace(input.ExitRegion))
	preferredRelays := make([]string, 0, len(input.PreferredRelayRegions))
	for _, region := range input.PreferredRelayRegions {
		if trimmed := strings.ToUpper(strings.TrimSpace(region)); trimmed != "" && !slices.Contains(preferredRelays, trimmed) {
			preferredRelays = append(preferredRelays, trimmed)
		}
	}
	sort.SliceStable(pool, func(i, j int) bool {
		ri := relayPreference(pool[i].dto, preferredRelays)
		rj := relayPreference(pool[j].dto, preferredRelays)
		if ri != rj {
			return ri < rj
		}
		return pool[i].dto.ID < pool[j].dto.ID
	})
	exits := make([]proxyPlanNode, 0, len(pool))
	for _, node := range pool {
		if exitRegion == "" || strings.EqualFold(effectiveRegion(node.dto), exitRegion) {
			exits = append(exits, node)
		}
	}
	reachCache := map[[2]int64]bool{}
	canReach := func(from, to model.Server) bool {
		key := [2]int64{from.ID, to.ID}
		if ok, cached := reachCache[key]; cached {
			return ok
		}
		_, err := core.ResolveReachableServerEntryAddress(from, to)
		ok := err == nil
		reachCache[key] = ok
		return ok
	}

	type plannedChain struct {
		hops           []proxyPlanNode
		preferredCount int
		bestRelayRank  int
	}
	const maxDirectChains = 32
	const maxPlannedChains = 96
	chains := make([]plannedChain, 0, 16)
	seenChains := map[string]bool{}
	chainKey := func(nodes []proxyPlanNode) string {
		parts := make([]string, len(nodes))
		for i, n := range nodes {
			parts[i] = formatInt64(n.dto.ID)
		}
		return strings.Join(parts, "->")
	}
	recordChain := func(nodes []proxyPlanNode) {
		if len(chains) >= maxPlannedChains {
			return
		}
		key := chainKey(nodes)
		if seenChains[key] {
			return
		}
		seenChains[key] = true
		bestRank := len(preferredRelays) + 1
		preferredCount := 0
		for _, relay := range nodes[:len(nodes)-1] {
			rank := relayPreference(relay.dto, preferredRelays)
			if rank < len(preferredRelays) {
				preferredCount++
				if rank < bestRank {
					bestRank = rank
				}
			}
		}
		copied := append([]proxyPlanNode(nil), nodes...)
		chains = append(chains, plannedChain{
			hops:           copied,
			preferredCount: preferredCount,
			bestRelayRank:  bestRank,
		})
	}

	// 1-hop direct chains (entry -> exit).
	for _, exit := range exits {
		if len(chains) >= maxDirectChains {
			break
		}
		if canReach(entryNode.model, exit.model) {
			recordChain([]proxyPlanNode{exit})
		}
	}
	// Multi-hop chains (entry -> relay... -> exit) up to max_hops.
	if input.MaxHops >= 2 && len(exits) > 0 {
		// Explore by increasing hop count (2..MaxHops) with preferred relays ordered first.
		var buildRelays func(prefix []proxyPlanNode, targetLen int)
		buildRelays = func(prefix []proxyPlanNode, targetLen int) {
			if len(chains) >= maxPlannedChains {
				return
			}
			prev := entryNode.model
			if len(prefix) > 0 {
				prev = prefix[len(prefix)-1].model
			}
			if len(prefix) == targetLen-1 {
				for _, exit := range exits {
					if len(chains) >= maxPlannedChains {
						return
					}
					if containsPlanNode(prefix, exit.dto.ID) {
						continue
					}
					if canReach(prev, exit.model) {
						recordChain(append(prefix[:len(prefix):len(prefix)], exit))
					}
				}
				return
			}
			for _, relay := range pool {
				if len(chains) >= maxPlannedChains {
					return
				}
				if containsPlanNode(prefix, relay.dto.ID) {
					continue
				}
				if !canReach(prev, relay.model) {
					continue
				}
				buildRelays(append(prefix[:len(prefix):len(prefix)], relay), targetLen)
			}
		}
		for hopCount := 2; hopCount <= input.MaxHops && len(chains) < maxPlannedChains; hopCount++ {
			buildRelays(nil, hopCount)
		}
	}

	objective := strings.ToLower(strings.TrimSpace(input.Objective))
	preferMinHops := objective == "min_hops" || objective == "direct" || objective == "lowest_hops"
	sort.SliceStable(chains, func(i, j int) bool {
		a, b := chains[i], chains[j]
		if !preferMinHops && len(preferredRelays) > 0 {
			aHas := a.preferredCount > 0
			bHas := b.preferredCount > 0
			if aHas != bHas {
				return aHas
			}
			if a.bestRelayRank != b.bestRelayRank {
				return a.bestRelayRank < b.bestRelayRank
			}
			if a.preferredCount != b.preferredCount {
				return a.preferredCount > b.preferredCount
			}
			if len(a.hops) != len(b.hops) {
				return len(a.hops) < len(b.hops)
			}
		} else {
			if len(a.hops) != len(b.hops) {
				return len(a.hops) < len(b.hops)
			}
			if a.bestRelayRank != b.bestRelayRank {
				return a.bestRelayRank < b.bestRelayRank
			}
			if a.preferredCount != b.preferredCount {
				return a.preferredCount > b.preferredCount
			}
		}
		for idx := 0; idx < len(a.hops) && idx < len(b.hops); idx++ {
			if a.hops[idx].dto.ID != b.hops[idx].dto.ID {
				return a.hops[idx].dto.ID < b.hops[idx].dto.ID
			}
		}
		return len(a.hops) < len(b.hops)
	})

	candidates := []map[string]any{}
	for _, inbound := range entryInbounds {
		for _, chain := range chains {
			exit := chain.hops[len(chain.hops)-1].dto
			baseRevisions := map[string]string{
				"inbound:" + formatInt64(inbound.ID): inbound.UpdatedAt.UTC().Format(time.RFC3339Nano),
			}
			steps := make([]map[string]any, 0, len(chain.hops))
			for _, hop := range chain.hops {
				baseRevisions["server:"+formatInt64(hop.dto.ID)] = hop.dto.Revision
				steps = append(steps, map[string]any{
					"node_type":      model.ProxyPathStepServerInbound,
					"transport_mode": model.ProxyPathTransportSingBox,
					"server_id":      hop.dto.ID,
				})
			}
			operation := map[string]any{
				"capability": "topology.write",
				"input": map[string]any{
					"path":  map[string]any{"kind": model.ProxyPathKindChain, "name_mode": model.ProxyPathNameAuto, "name_template": []any{}, "inbound_id": inbound.ID, "exit_region_mode": "auto", "enabled": true},
					"steps": steps,
				},
			}
			candidates = append(candidates, map[string]any{
				"entry_server_id": input.EntryServerID, "entry_inbound_id": inbound.ID, "exit_server_id": exit.ID,
				"exit_region": effectiveRegion(exit), "hops": len(chain.hops), "objective": strings.TrimSpace(input.Objective),
				"requires_topology_changeset": true, "suggested_changeset": map[string]any{"base_revisions": baseRevisions, "operation": operation},
			})
			if len(candidates) == 5 {
				break
			}
		}
		if len(candidates) == 5 {
			break
		}
	}
	warnings := []string{}
	if len(entryInbounds) == 0 {
		if skippedSingleIdentity > 0 {
			warnings = append(warnings, "入口服务器已启用的单身份入站均已绑定代理路径，无法新增分支")
		} else {
			warnings = append(warnings, "入口服务器没有可用于代理拓扑的已启用入站")
		}
	} else if len(candidates) == 0 {
		warnings = append(warnings, "没有满足地域、在线状态与网络可达性约束的出口或中转路径")
	}
	result := PlanResult{Kind: "proxy_path", Valid: len(candidates) > 0, Warnings: warnings, Candidates: candidates}
	if len(candidates) > 0 {
		result.SuggestedChangeset = candidates[0]["suggested_changeset"].(map[string]any)
	}
	return result, nil
}

type proxyPlanNode struct {
	model model.Server
	dto   ServerDTO
}

func containsPlanNode(nodes []proxyPlanNode, id int64) bool {
	for _, node := range nodes {
		if node.dto.ID == id {
			return true
		}
	}
	return false
}

func (s *Service) PlanDeployment(ctx context.Context, principal Principal, raw json.RawMessage) (PlanResult, error) {
	var input struct {
		ServerIDs []int64 `json:"server_ids"`
		Reason    string  `json:"reason"`
	}
	if err := strictUnmarshal(raw, &input); err != nil {
		return PlanResult{}, err
	}
	if len(input.ServerIDs) == 0 || len(input.ServerIDs) > 100 {
		return PlanResult{}, errors.New("server_ids must contain between 1 and 100 items")
	}
	candidates := []map[string]any{}
	warnings := []string{}
	baseRevisions := map[string]string{}
	for _, id := range slices.Compact(input.ServerIDs) {
		server, err := s.GetServer(ctx, principal, id)
		if err != nil {
			return PlanResult{}, err
		}
		ready := server.AgentConnected && server.Status == model.ServerOnline
		if !ready {
			warnings = append(warnings, "服务器 "+formatInt64(id)+" 当前未在线连接")
		}
		baseRevisions["server:"+formatInt64(id)] = server.Revision
		candidates = append(candidates, map[string]any{"server_id": id, "revision": server.Revision, "ready": ready, "requires_core_reload": true})
	}
	return PlanResult{Kind: "deployment", Valid: len(warnings) == 0, Warnings: warnings, Candidates: candidates, SuggestedChangeset: map[string]any{
		"base_revisions": baseRevisions,
		"operation":      map[string]any{"capability": "deployments.apply", "input": map[string]any{"server_ids": input.ServerIDs, "reason": strings.TrimSpace(input.Reason)}},
	}}, nil
}

func (s *Service) PlanIncidentResponse(ctx context.Context, principal Principal, raw json.RawMessage) (PlanResult, error) {
	var input struct {
		IncidentID   string   `json:"incident_id"`
		UserID       int64    `json:"user_id"`
		RuleScore    float64  `json:"rule_score"`
		AnomalyScore float64  `json:"anomaly_score"`
		EvidenceRefs []string `json:"evidence_refs"`
	}
	if err := strictUnmarshal(raw, &input); err != nil {
		return PlanResult{}, err
	}
	if input.UserID <= 0 || !principal.AllowsInt64("user_ids", input.UserID) {
		return PlanResult{}, errors.New("authorized user_id is required")
	}
	if _, err := s.store.GetUser(ctx, input.UserID); err != nil {
		return PlanResult{}, err
	}
	actions := []string{"notify_admin", "request_manual_review"}
	if input.RuleScore >= 80 && input.AnomalyScore >= 80 {
		actions = append(actions, "propose_temporary_subscription_suspension")
	}
	candidate := map[string]any{"incident_id": strings.TrimSpace(input.IncidentID), "user_id": input.UserID, "recommended_actions": actions, "evidence_refs": input.EvidenceRefs, "automatic_enforcement": false}
	return PlanResult{Kind: "incident_response", Valid: true, Warnings: []string{"处置建议不替代 Controller 规则与人工审批"}, Candidates: []map[string]any{candidate}}, nil
}

func relayPreference(server ServerDTO, preferred []string) int {
	region := effectiveRegion(server)
	for index, item := range preferred {
		if strings.EqualFold(region, strings.TrimSpace(item)) {
			return index
		}
	}
	return len(preferred) + 1
}

func effectiveRegion(server ServerDTO) string {
	if server.RegionCode != "" {
		return server.RegionCode
	}
	return server.DetectedRegionCode
}
