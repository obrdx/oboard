package core

import (
	"fmt"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

// ExternalOutboundSupportsUDP reports whether an imported third-party outbound
// can forward UDP traffic, along with a human-readable reason when it is
// deterministically TCP-only (HTTP proxies, SOCKS4/4a, or explicit network=tcp).
func ExternalOutboundSupportsUDP(external model.ExternalOutbound) (bool, string) {
	label := strings.TrimSpace(external.Name)
	if label == "" {
		label = fmt.Sprintf("#%d", external.ID)
	}
	switch external.Protocol {
	case model.ProtocolHTTP:
		return false, fmt.Sprintf("出站 %s（HTTP 代理）仅支持 TCP，不支持 UDP", label)
	case model.ProtocolSocks:
		cfg, err := ParseSocksExternalConfig(external.ConfigJSON)
		if err == nil && (cfg.Version == "4" || cfg.Version == "4a") {
			return false, fmt.Sprintf("出站 %s（SOCKS%s）仅支持 TCP，不支持 UDP", label, cfg.Version)
		}
		extra := parseExtra(external.ConfigJSON)
		if strings.EqualFold(strings.TrimSpace(stringValue(extra, "network", "")), "tcp") {
			return false, fmt.Sprintf("出站 %s 已设为仅 TCP（不支持 UDP）", label)
		}
		return true, ""
	default:
		extra := parseExtra(external.ConfigJSON)
		if strings.EqualFold(strings.TrimSpace(stringValue(extra, "network", "")), "tcp") {
			return false, fmt.Sprintf("出站 %s 已设为仅 TCP（不支持 UDP）", label)
		}
		return true, ""
	}
}

// ProxyPathStepSupportsUDP reports whether one step of a proxy path supports UDP.
func ProxyPathStepSupportsUDP(step model.ProxyPathStep, inboundByID map[int64]model.Inbound, externalByID map[int64]model.ExternalOutbound) (bool, string) {
	switch step.NodeType {
	case model.ProxyPathStepImported:
		if step.ExternalOutboundID == nil || *step.ExternalOutboundID == 0 {
			return true, ""
		}
		ext, ok := externalByID[*step.ExternalOutboundID]
		if !ok {
			return true, ""
		}
		return ExternalOutboundSupportsUDP(ext)
	case model.ProxyPathStepServerInbound:
		if step.InboundID != nil && *step.InboundID != 0 {
			if inbound, ok := inboundByID[*step.InboundID]; ok {
				if inbound.Protocol == model.ProtocolSSH {
					return false, fmt.Sprintf("第 %d 跳复用入口 %s（SSH）仅支持 TCP", step.Position, inbound.Name)
				}
				extra := parseExtra(inbound.ConfigJSON)
				if strings.EqualFold(strings.TrimSpace(stringValue(extra, "network", "")), "tcp") {
					return false, fmt.Sprintf("第 %d 跳复用入口 %s 仅支持 TCP", step.Position, inbound.Name)
				}
			}
			return true, ""
		}
		cfg, err := ParseProxyPathChainConfig(step.ConfigJSON)
		if err == nil && cfg.Protocol == model.ProtocolOProto && cfg.OProtoUDP == "off" {
			return false, fmt.Sprintf("第 %d 跳 OProto 链路已关闭 UDP", step.Position)
		}
		return true, ""
	default:
		return true, ""
	}
}

// ProxyPathDownstreamSupportsUDP checks all steps at or after fromPosition on
// a single path. If any downstream hop or final exit is TCP-only, upstream hops
// must stop forwarding UDP/UoT to it.
func ProxyPathDownstreamSupportsUDP(pathSteps []model.ProxyPathStep, fromPosition int, inboundByID map[int64]model.Inbound, externalByID map[int64]model.ExternalOutbound) (bool, string) {
	for _, step := range pathSteps {
		if step.Position < fromPosition {
			continue
		}
		if ok, reason := ProxyPathStepSupportsUDP(step, inboundByID, externalByID); !ok {
			return false, reason
		}
	}
	return true, ""
}

// ProxyPathSupportsUDP reports whether the full path (all steps from hop 1 to exit)
// supports UDP forwarding.
func ProxyPathSupportsUDP(pathSteps []model.ProxyPathStep, inboundByID map[int64]model.Inbound, externalByID map[int64]model.ExternalOutbound) (bool, string) {
	return ProxyPathDownstreamSupportsUDP(pathSteps, 1, inboundByID, externalByID)
}

// ProxyPathUDPWarning returns an operator-facing warning when a proxy path
// cannot forward UDP end-to-end and OBoard automatically downgrades upstream
// hops and subscriptions to TCP-only.
func ProxyPathUDPWarning(pathSteps []model.ProxyPathStep, inboundByID map[int64]model.Inbound, externalByID map[int64]model.ExternalOutbound) string {
	ok, reason := ProxyPathSupportsUDP(pathSteps, inboundByID, externalByID)
	if ok || reason == "" {
		return ""
	}
	return fmt.Sprintf("%s；该路径已自动降级为仅 TCP（关闭上游 OProto/链式 UDP 转发并向订阅声明不支持 UDP）", reason)
}

// applyTCPOnlyOutbound enforces TCP-only semantics on a rendered sing-box outbound
// when downstream hops on the path do not support UDP.
func applyTCPOnlyOutbound(item map[string]any) {
	if item == nil {
		return
	}
	switch stringFromAny(item["type"]) {
	case "oproto":
		item["udp"] = "off"
		item["quic_mode"] = "reject"
	case "shadowsocks", "vless", "vmess", "trojan", "socks", "snell", "hysteria2", "anytls":
		item["network"] = "tcp"
		delete(item, "udp_over_tcp")
	}
}
