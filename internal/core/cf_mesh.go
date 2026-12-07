package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

// ParseStepInterconnect extracts the optional interconnect object from a
// proxy_path_step's config_json. Returns (zero, false) when not configured.
func ParseStepInterconnect(raw string) (model.StepInterconnectConfig, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return model.StepInterconnectConfig{}, false
	}
	var envelope struct {
		Interconnect *model.StepInterconnectConfig `json:"interconnect"`
	}
	if err := json.Unmarshal([]byte(trimmed), &envelope); err != nil || envelope.Interconnect == nil {
		return model.StepInterconnectConfig{}, false
	}
	ic := *envelope.Interconnect
	ic.Type = strings.ToLower(strings.TrimSpace(ic.Type))
	if ic.Type == "" {
		return model.StepInterconnectConfig{}, false
	}
	return ic, true
}

// ValidateStepInterconnectConfig validates the interconnect field inside a
// step config map and returns a normalized copy (or nil if absent). Arbitrary
// private IP fields or unknown providers are rejected.
func ValidateStepInterconnectConfig(cfg map[string]any) (*model.StepInterconnectConfig, error) {
	raw, exists := cfg["interconnect"]
	if !exists || raw == nil {
		return nil, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("interconnect 必须是对象")
	}
	for k := range obj {
		if k != "type" && k != "network_id" {
			return nil, fmt.Errorf("interconnect 不支持字段 %q（Mesh 地址由后端从已核验成员解析）", k)
		}
	}
	kind := strings.ToLower(strings.TrimSpace(stringValue(obj, "type", "")))
	if kind == "" {
		return nil, nil
	}
	if kind != model.InterconnectProviderCloudflareMesh {
		return nil, fmt.Errorf("不支持的互联网络类型 %q", kind)
	}
	netID := int64(intValueFromMap(obj, "network_id", 0))
	if netID <= 0 {
		return nil, errors.New("interconnect.network_id 必须为正整数")
	}
	return &model.StepInterconnectConfig{Type: kind, NetworkID: netID}, nil
}

// InterconnectScopeKey returns "" for normal public chain steps, or
// "cf_mesh:<network_id>" for CF Mesh chain steps so shared services, port
// allocations, and tags stay strictly isolated from public listeners.
func InterconnectScopeKey(step model.ProxyPathStep) string {
	ic, ok := ParseStepInterconnect(step.ConfigJSON)
	if !ok || ic.Type != model.InterconnectProviderCloudflareMesh || ic.NetworkID <= 0 {
		return ""
	}
	return fmt.Sprintf("cf_mesh:%d", ic.NetworkID)
}

func SortProxyPathSteps(steps []model.ProxyPathStep) {
	sort.SliceStable(steps, func(i, j int) bool {
		if steps[i].Position == steps[j].Position {
			return steps[i].ID < steps[j].ID
		}
		return steps[i].Position < steps[j].Position
	})
}

// InboundAcceptsMeshIP reports whether an existing inbound's configured listen
// address already accepts connections on meshIP without widening its public
// listen scope.
func InboundAcceptsMeshIP(inbound model.Inbound, targetServer model.Server, meshIP string) bool {
	meshAddr, err := netip.ParseAddr(strings.TrimSpace(meshIP))
	if err != nil {
		return false
	}
	meshAddr = meshAddr.Unmap()
	listen := strings.TrimSpace(EffectiveListenIP(targetServer, inbound.ListenIP))
	if listen == "" || listen == "0.0.0.0" {
		return meshAddr.Is4()
	}
	if listen == "::" || listen == "*" {
		// On Linux dual-stack wildcard :: accepts both IPv4 and IPv6.
		return true
	}
	listenAddr, err := netip.ParseAddr(listen)
	if err != nil {
		return false
	}
	return listenAddr.Unmap() == meshAddr
}

func meshMemberMap(members []model.ServerMeshMember) map[int64]model.ServerMeshMember {
	out := make(map[int64]model.ServerMeshMember, len(members))
	for _, m := range members {
		out[m.ServerID] = m
	}
	return out
}

func resolveVerifiedMeshIP(members map[int64]model.ServerMeshMember, serverID, networkID int64) (model.ServerMeshMember, error) {
	m, ok := members[serverID]
	if !ok || m.NetworkID != networkID || strings.TrimSpace(m.MeshIP) == "" {
		return model.ServerMeshMember{}, fmt.Errorf("服务器 #%d 缺少互联网络 #%d 的有效 Mesh 地址", serverID, networkID)
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(m.MeshIP)); err != nil {
		return model.ServerMeshMember{}, fmt.Errorf("服务器 #%d 的 Mesh 地址无效: %w", serverID, err)
	}
	return m, nil
}

// BuildMeshProbeOutbound renders an isolated sing-box outbound JSON targeting
// targetMember.MeshIP on the resolved chain inbound so the source Agent can
// execute real protocol authentication and connectivity verification over CF
// Mesh via kernel POST /outbounds/mesh-probe.
func BuildMeshProbeOutbound(path model.ProxyPath, step model.ProxyPathStep, sourceServer, targetServer model.Server, sourceMember, targetMember model.ServerMeshMember, inbound model.Inbound) (map[string]any, error) {
	if strings.TrimSpace(targetMember.MeshIP) == "" {
		return nil, errors.New("目标服务器缺少有效 Mesh 地址")
	}
	targetServer.EntryAddress = strings.TrimSpace(targetMember.MeshIP)
	user := proxyPathLinkUser(path, inbound)
	if step.InboundID == nil || *step.InboundID == 0 {
		user = proxyPathInternalUser(path, step)
	}
	adapter, err := AdapterFor(inbound.Protocol)
	if err != nil {
		return nil, err
	}
	item, err := adapter.SubscriptionNode(user, inbound, targetServer)
	if err != nil {
		return nil, err
	}
	if inbound.Protocol == model.ProtocolOProto {
		if err := applyOProtoStepOutboundOptions(item, step, targetServer); err != nil {
			return nil, err
		}
	}
	item["tag"] = "mesh-probe"
	// Fail-closed source binding inside Mesh CIDR.
	if srcAddr, err := netip.ParseAddr(strings.TrimSpace(sourceMember.MeshIP)); err == nil {
		srcAddr = srcAddr.Unmap()
		if srcAddr.Is4() {
			item["inet4_bind_address"] = srcAddr.String()
		} else if srcAddr.Is6() {
			item["inet6_bind_address"] = srcAddr.String()
		}
	}
	if iface := strings.TrimSpace(sourceMember.MeshInterface); iface != "" {
		item["bind_interface"] = iface
	}
	delete(item, "detour")
	applyServerNetworkPolicy(item, sourceServer, inbound.Protocol, false)
	delete(item, "domain_resolver")
	omitUnsupportedDialTCPFastOpen(item)
	return item, nil
}

// ResolveMeshStepInbound returns the effective target inbound (either the
// explicitly reused inbound or the generated Mesh-scoped shared chain service)
// for a CF Mesh step so link verification probes the exact deployed listener.
func ResolveMeshStepInbound(paths []model.ProxyPath, steps []model.ProxyPathStep, servers []model.Server, inbounds []model.Inbound, ledger *ProxyPathPortLedger, members []model.ServerMeshMember, step model.ProxyPathStep) (model.Inbound, error) {
	if step.InboundID != nil && *step.InboundID != 0 {
		for _, in := range inbounds {
			if in.ID == *step.InboundID {
				return in, nil
			}
		}
		return model.Inbound{}, errors.New("目标复用入口不存在")
	}
	if step.ServerID == nil || *step.ServerID == 0 {
		return model.Inbound{}, errors.New("目标服务器缺失")
	}
	services, err := buildProxyPathChainServices(paths, steps, servers, inbounds, ledger, members)
	if err != nil {
		return model.Inbound{}, err
	}
	service, ok := proxyPathChainServiceForStep(services, step, *step.ServerID)
	if !ok || service == nil {
		return model.Inbound{}, errors.New("未找到对应的 CF Mesh 共享链式服务")
	}
	return service.Inbound, nil
}
