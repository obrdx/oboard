package core

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
	"golang.org/x/crypto/ssh"
)

func ValidateTunnelType(v model.TunnelType) error {
	switch v {
	case model.TunnelTypeWireGuard, model.TunnelTypeSSH:
		return nil
	default:
		return fmt.Errorf("unsupported tunnel type %q", v)
	}
}

func ValidateTunnels(servers []model.Server, tunnels []model.Tunnel) error {
	known := map[int64]bool{}
	for _, s := range servers {
		known[s.ID] = true
	}
	for _, t := range tunnels {
		if !t.Enabled {
			continue
		}
		if strings.TrimSpace(t.Name) == "" {
			return errors.New("tunnel name required")
		}
		if t.SourceServerID == 0 || t.TargetServerID == 0 {
			return errors.New("source_server_id and target_server_id required")
		}
		if t.SourceServerID == t.TargetServerID {
			return errors.New("tunnel source and target must be different")
		}
		if !known[t.SourceServerID] {
			return fmt.Errorf("source server %d does not exist", t.SourceServerID)
		}
		if !known[t.TargetServerID] {
			return fmt.Errorf("target server %d does not exist", t.TargetServerID)
		}
		if err := ValidateTunnelType(t.Type); err != nil {
			return err
		}
		if err := ValidateTunnelConfig(t); err != nil {
			return err
		}
		if t.ListenPort != 0 {
			if err := ValidatePort(t.ListenPort); err != nil {
				return fmt.Errorf("listen_port: %w", err)
			}
		}
		if t.TargetPort != 0 {
			if err := ValidatePort(t.TargetPort); err != nil {
				return fmt.Errorf("target_port: %w", err)
			}
		}
	}
	return nil
}

func ValidateTunnelConfig(t model.Tunnel) error {
	if len(t.ConfigJSON) > 8192 {
		return errors.New("tunnel config_json is too large")
	}
	switch t.Type {
	case model.TunnelTypeWireGuard:
		return validateWireGuardTunnelConfig(t)
	case model.TunnelTypeSSH:
		return validateSSHTunnelConfig(t)
	default:
		return ValidateTunnelType(t.Type)
	}
}

const (
	DefaultWireGuardTunnelMTU = 1420
	MinWireGuardTunnelMTU     = 1280
	MaxWireGuardTunnelMTU     = 9000
)

func ValidateWireGuardTunnelMTU(mtu int) error {
	if mtu == 0 {
		return nil
	}
	if mtu < MinWireGuardTunnelMTU || mtu > MaxWireGuardTunnelMTU {
		return fmt.Errorf("wireguard mtu must be between %d and %d", MinWireGuardTunnelMTU, MaxWireGuardTunnelMTU)
	}
	return nil
}

func EffectiveWireGuardTunnelMTU(mtu int) int {
	if mtu > 0 {
		return mtu
	}
	return DefaultWireGuardTunnelMTU
}

type wireGuardPairConfig struct {
	ManagedPair         bool   `json:"managed_pair"`
	SourceAddress       string `json:"source_address,omitempty"`
	TargetAddress       string `json:"target_address,omitempty"`
	SourcePrivateKey    string `json:"source_private_key"`
	SourcePublicKey     string `json:"source_public_key"`
	TargetPrivateKey    string `json:"target_private_key"`
	TargetPublicKey     string `json:"target_public_key"`
	PersistentKeepalive int    `json:"persistent_keepalive"`
	MTU                 int    `json:"mtu,omitempty"`
	ChainMethod         string `json:"chain_method,omitempty"`
	ManagedBy           string `json:"managed_by,omitempty"`
	PathID              int64  `json:"path_id,omitempty"`
	StepID              int64  `json:"step_id,omitempty"`
}

func (pair wireGuardPairConfig) usesTunnelAddresses() bool {
	return pair.SourceAddress == "" && pair.TargetAddress == ""
}

func validateWireGuardTunnelConfig(t model.Tunnel) error {
	var pair wireGuardPairConfig
	if err := json.Unmarshal([]byte(firstNonEmpty(t.ConfigJSON, "{}")), &pair); err == nil && pair.ManagedPair {
		if err := strictJSON(t.ConfigJSON, &pair); err != nil {
			return fmt.Errorf("wireguard managed pair config_json: %w", err)
		}
		for _, key := range []string{pair.SourcePrivateKey, pair.SourcePublicKey, pair.TargetPrivateKey, pair.TargetPublicKey} {
			if unsafeScalar(key, 256) {
				return errors.New("wireguard managed pair keys must be non-empty safe strings")
			}
		}
		if pair.usesTunnelAddresses() {
			if err := validateWireGuardPairEndpoints(t); err != nil {
				return err
			}
		} else if err := validateIPPrefixList([]string{pair.SourceAddress, pair.TargetAddress}); err != nil {
			return fmt.Errorf("wireguard managed pair addresses: %w", err)
		}
		if pair.PersistentKeepalive < 0 || pair.PersistentKeepalive > 65535 {
			return errors.New("wireguard persistent_keepalive must be between 0 and 65535")
		}
		if err := ValidateWireGuardTunnelMTU(pair.MTU); err != nil {
			return err
		}
		return nil
	}
	var cfg struct {
		PrivateKey          string   `json:"private_key"`
		PeerPublicKey       string   `json:"peer_public_key"`
		AllowedIPs          []string `json:"allowed_ips"`
		PersistentKeepalive int      `json:"persistent_keepalive"`
		MTU                 int      `json:"mtu,omitempty"`
		ManagedBy           string   `json:"managed_by"`
		PathID              int64    `json:"path_id"`
		StepID              int64    `json:"step_id"`
	}
	if err := strictJSON(t.ConfigJSON, &cfg); err != nil {
		return fmt.Errorf("wireguard config_json: %w", err)
	}
	if unsafeScalar(cfg.PrivateKey, 256) || unsafeScalar(cfg.PeerPublicKey, 256) {
		return errors.New("wireguard keys must be non-empty strings without control characters and <= 256 bytes")
	}
	if cfg.PersistentKeepalive < 0 || cfg.PersistentKeepalive > 65535 {
		return errors.New("wireguard persistent_keepalive must be between 0 and 65535")
	}
	if err := ValidateWireGuardTunnelMTU(cfg.MTU); err != nil {
		return err
	}
	if t.LocalAddress != "" {
		if err := validateIPPrefixList([]string{t.LocalAddress}); err != nil {
			return fmt.Errorf("local_address: %w", err)
		}
	}
	if t.PeerAddress != "" {
		if err := validateIPPrefixList([]string{t.PeerAddress}); err != nil {
			return fmt.Errorf("peer_address: %w", err)
		}
	}
	if len(cfg.AllowedIPs) > 32 {
		return errors.New("wireguard allowed_ips supports at most 32 entries")
	}
	if len(cfg.AllowedIPs) > 0 {
		if err := validateIPPrefixList(cfg.AllowedIPs); err != nil {
			return fmt.Errorf("allowed_ips: %w", err)
		}
	}
	return nil
}

func validateWireGuardPairEndpoints(t model.Tunnel) error {
	local, err := netip.ParsePrefix(t.LocalAddress)
	if err != nil {
		return errors.New("本端地址必须是有效的 CIDR")
	}
	peer, err := netip.ParsePrefix(t.PeerAddress)
	if err != nil {
		return errors.New("对端地址必须是有效的 CIDR")
	}
	if local.Addr().BitLen() != peer.Addr().BitLen() || local.Addr() == peer.Addr() {
		return errors.New("隧道两端必须使用同一 IP 版本的不同地址")
	}
	if t.TargetPort == 0 {
		return errors.New("请填写目标服务器的 WireGuard UDP 端口")
	}
	return nil
}

func wireGuardKeyGenerationSettings(t model.Tunnel) (int, int, error) {
	if t.Type != model.TunnelTypeWireGuard {
		return 0, 0, errors.New("generate_keys requires a WireGuard tunnel")
	}
	if err := validateWireGuardPairEndpoints(t); err != nil {
		return 0, 0, err
	}
	cfg := struct {
		PersistentKeepalive int `json:"persistent_keepalive"`
		MTU                 int `json:"mtu,omitempty"`
	}{PersistentKeepalive: 25}
	if err := strictJSON(t.ConfigJSON, &cfg); err != nil {
		return 0, 0, fmt.Errorf("generate_keys accepts only persistent_keepalive and mtu in config_json: %w", err)
	}
	if cfg.PersistentKeepalive < 0 || cfg.PersistentKeepalive > 65535 {
		return 0, 0, errors.New("wireguard persistent_keepalive must be between 0 and 65535")
	}
	if err := ValidateWireGuardTunnelMTU(cfg.MTU); err != nil {
		return 0, 0, err
	}
	return cfg.PersistentKeepalive, EffectiveWireGuardTunnelMTU(cfg.MTU), nil
}

func ValidateWireGuardKeyGeneration(t model.Tunnel) error {
	_, _, err := wireGuardKeyGenerationSettings(t)
	return err
}

func GenerateWireGuardTunnelKeys(t *model.Tunnel) error {
	keepalive, mtu, err := wireGuardKeyGenerationSettings(*t)
	if err != nil {
		return err
	}
	source, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	target, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	config, err := json.Marshal(wireGuardPairConfig{
		ManagedPair:         true,
		SourcePrivateKey:    base64.StdEncoding.EncodeToString(source.Bytes()),
		SourcePublicKey:     base64.StdEncoding.EncodeToString(source.PublicKey().Bytes()),
		TargetPrivateKey:    base64.StdEncoding.EncodeToString(target.Bytes()),
		TargetPublicKey:     base64.StdEncoding.EncodeToString(target.PublicKey().Bytes()),
		PersistentKeepalive: keepalive,
		MTU:                 mtu,
	})
	if err != nil {
		return err
	}
	t.ConfigJSON = string(config)
	return nil
}

func validateSSHTunnelConfig(t model.Tunnel) error {
	var cfg struct {
		ManagedPair      bool     `json:"managed_pair"`
		Role             string   `json:"role"`
		User             string   `json:"user"`
		KeyPath          string   `json:"key_path"`
		ClientPrivateKey string   `json:"client_private_key"`
		ClientPublicKey  string   `json:"client_public_key"`
		AuthorizedKey    string   `json:"authorized_key"`
		PermitOpen       string   `json:"permit_open"`
		ServerPort       int      `json:"server_port"`
		LocalForward     string   `json:"local_forward"`
		RemoteForward    string   `json:"remote_forward"`
		ExtraArgs        []string `json:"extra_args"`
		ManagedBy        string   `json:"managed_by"`
		ChainMethod      string   `json:"chain_method"`
		PathID           int64    `json:"path_id"`
		StepID           int64    `json:"step_id"`
	}
	if err := strictJSON(t.ConfigJSON, &cfg); err != nil {
		return fmt.Errorf("ssh config_json: %w", err)
	}
	if !safeSSHUser(cfg.User) {
		return errors.New("ssh user must match [A-Za-z0-9._-]{1,64}")
	}
	if cfg.ManagedPair {
		switch cfg.Role {
		case "":
			if err := validateSSHPrivateKey(cfg.ClientPrivateKey); err != nil {
				return fmt.Errorf("ssh managed client_private_key: %w", err)
			}
			if err := validateSSHPublicKey(cfg.ClientPublicKey); err != nil {
				return fmt.Errorf("ssh managed client_public_key: %w", err)
			}
		case "client":
			if err := validateSSHPrivateKey(cfg.ClientPrivateKey); err != nil {
				return fmt.Errorf("ssh managed client_private_key: %w", err)
			}
		case "server":
			if err := validateSSHPublicKey(cfg.AuthorizedKey); err != nil {
				return fmt.Errorf("ssh managed authorized_key: %w", err)
			}
			if err := validateSSHPermitOpen(cfg.PermitOpen); err != nil {
				return fmt.Errorf("ssh managed permit_open: %w", err)
			}
			if err := ValidatePort(cfg.ServerPort); err != nil {
				return fmt.Errorf("ssh managed server_port: %w", err)
			}
		default:
			return errors.New("ssh managed role must be client or server")
		}
	}
	if cfg.KeyPath != "" {
		if unsafeScalar(cfg.KeyPath, 512) || !filepath.IsAbs(cfg.KeyPath) || strings.Contains(filepath.Clean(cfg.KeyPath), "..") {
			return errors.New("ssh key_path must be an absolute safe path")
		}
	}
	if len(cfg.ExtraArgs) > 0 {
		return errors.New("ssh extra_args is disabled; use first-class tunnel fields instead")
	}
	if err := validateSSHForward(cfg.LocalForward); err != nil {
		return fmt.Errorf("local_forward: %w", err)
	}
	if err := validateSSHForward(cfg.RemoteForward); err != nil {
		return fmt.Errorf("remote_forward: %w", err)
	}
	return nil
}

func validateSSHPrivateKey(raw string) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return errors.New("must be a non-empty OpenSSH private key")
	}
	if _, err := ssh.ParseRawPrivateKey([]byte(raw)); err != nil {
		return errors.New("must be a valid OpenSSH private key")
	}
	return nil
}

func validateSSHPublicKey(raw string) error {
	if len(raw) == 0 || len(raw) > 1024 || strings.ContainsAny(raw, "\r\n") {
		return errors.New("must be a non-empty SSH public key")
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw)); err != nil {
		return errors.New("must be a valid SSH public key")
	}
	return nil
}

func validateSSHPermitOpen(raw string) error {
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return errors.New("must be host:port")
	}
	if err := ValidateSafeHost(host); err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return errors.New("port must be numeric")
	}
	return ValidatePort(port)
}

func strictJSON(raw string, v any) error {
	if strings.TrimSpace(raw) == "" {
		raw = "{}"
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func unsafeScalar(v string, max int) bool {
	if strings.TrimSpace(v) == "" || len(v) > max {
		return true
	}
	for _, r := range v {
		if r == 0 || r == '\n' || r == '\r' {
			return true
		}
	}
	return false
}

func validateIPPrefixList(items []string) error {
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			return errors.New("empty IP prefix")
		}
		if _, err := netip.ParsePrefix(item); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(item); err == nil {
			continue
		}
		return fmt.Errorf("%q is not an IP/CIDR prefix", item)
	}
	return nil
}

func safeSSHUser(user string) bool {
	if user == "" || len(user) > 64 {
		return false
	}
	for _, r := range user {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func parseSSHForwardSpec(spec string) (bindAddr string, bindPort int, targetHost string, targetPort int, err error) {
	v := strings.TrimSpace(spec)
	if v == "" {
		return "", 0, "", 0, errors.New("forward spec is empty")
	}
	if unsafeScalar(v, 512) || strings.HasPrefix(v, "-") || strings.ContainsAny(v, " \t") {
		return "", 0, "", 0, errors.New("forward spec contains unsafe characters")
	}
	tokens, err := splitSSHForwardTokens(v)
	if err != nil || (len(tokens) != 3 && len(tokens) != 4) {
		return "", 0, "", 0, errors.New("forward spec must be [bind:]port:host:hostport")
	}
	idx := 0
	if len(tokens) == 4 {
		bindAddr = tokens[0]
		idx = 1
		if bindAddr != "" && bindAddr != "*" {
			if _, parseErr := netip.ParseAddr(bindAddr); parseErr != nil {
				if hostErr := ValidateSafeHost(bindAddr); hostErr != nil {
					return "", 0, "", 0, fmt.Errorf("invalid forward bind address %q", bindAddr)
				}
			}
		}
	}
	bindPort, err = strconv.Atoi(tokens[idx])
	if err != nil || ValidatePort(bindPort) != nil {
		return "", 0, "", 0, fmt.Errorf("invalid forward listen port %q", tokens[idx])
	}
	targetHost = tokens[idx+1]
	if targetHost == "" {
		return "", 0, "", 0, errors.New("forward target host is required")
	}
	if _, parseErr := netip.ParseAddr(targetHost); parseErr != nil {
		if hostErr := ValidateSafeHost(targetHost); hostErr != nil {
			return "", 0, "", 0, fmt.Errorf("invalid forward target host %q", targetHost)
		}
	}
	targetPort, err = strconv.Atoi(tokens[idx+2])
	if err != nil || ValidatePort(targetPort) != nil {
		return "", 0, "", 0, fmt.Errorf("invalid forward target port %q", tokens[idx+2])
	}
	return bindAddr, bindPort, targetHost, targetPort, nil
}

func splitSSHForwardTokens(v string) ([]string, error) {
	tokens := make([]string, 0, 4)
	for i := 0; i < len(v); {
		if v[i] == '[' {
			end := strings.IndexByte(v[i+1:], ']')
			if end < 0 {
				return nil, errors.New("unclosed bracket")
			}
			tokens = append(tokens, v[i+1:i+1+end])
			i += end + 2
			if i < len(v) {
				if v[i] != ':' {
					return nil, errors.New("expected ':' after ']'")
				}
				i++
				if i == len(v) {
					tokens = append(tokens, "")
				}
			}
			continue
		}
		colon := strings.IndexByte(v[i:], ':')
		if colon < 0 {
			tokens = append(tokens, v[i:])
			break
		}
		tokens = append(tokens, v[i:i+colon])
		i += colon + 1
		if i == len(v) {
			tokens = append(tokens, "")
		}
	}
	return tokens, nil
}

func validateSSHForward(v string) error {
	if v == "" {
		return nil
	}
	_, _, _, _, err := parseSSHForwardSpec(v)
	return err
}

func ValidateTunnelEndpoint(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if unsafeScalar(raw, 253) || strings.HasPrefix(raw, "-") {
		return errors.New("endpoint contains unsafe characters")
	}
	for _, r := range raw {
		if r == ' ' || r == '\t' || r == '/' {
			return errors.New("endpoint contains unsafe characters")
		}
	}
	if strings.Contains(raw, "://") || strings.Contains(raw, "@") {
		return errors.New("endpoint must be a host or IP, not a URL/user@host")
	}
	return ValidateSafeHost(raw)
}

func BuildTunnelPlan(version int64, server model.Server, servers []model.Server, tunnels []model.Tunnel) (model.TunnelPlan, error) {
	byID := map[int64]model.Server{}
	for _, item := range servers {
		byID[item.ID] = item
	}
	out := make([]model.Tunnel, 0)
	for _, t := range tunnels {
		if !t.Enabled {
			continue
		}
		if t.Type == model.TunnelTypeWireGuard {
			if projected, ok, err := projectManagedWireGuardPair(t, server.ID); err != nil {
				return model.TunnelPlan{}, err
			} else if ok {
				if err := ValidateTunnelConfig(projected); err != nil {
					return model.TunnelPlan{}, err
				}
				if server.ID == t.TargetServerID {
					out = append(out, projected)
					continue
				}
				t = projected
			} else if t.SourceServerID == server.ID {
				normalized, err := normalizeProjectedWireGuardTunnel(t)
				if err != nil {
					return model.TunnelPlan{}, err
				}
				t = normalized
			}
		}
		if t.Type == model.TunnelTypeSSH {
			if projected, ok, err := projectManagedSSHPair(t, server.ID); err != nil {
				return model.TunnelPlan{}, err
			} else if ok {
				if err := ValidateTunnelConfig(projected); err != nil {
					return model.TunnelPlan{}, err
				}
				if server.ID == t.TargetServerID {
					out = append(out, projected)
					continue
				}
				t = projected
			}
		}
		if t.SourceServerID != server.ID {
			continue
		}
		if err := ValidateTunnelType(t.Type); err != nil {
			return model.TunnelPlan{}, err
		}
		if strings.TrimSpace(t.TargetEndpoint) == "" {
			target, ok := byID[t.TargetServerID]
			if !ok {
				return model.TunnelPlan{}, fmt.Errorf("target server %d does not exist", t.TargetServerID)
			}
			address, err := ResolveReachableServerEntryAddress(server, target)
			if err != nil {
				return model.TunnelPlan{}, fmt.Errorf("tunnel %q: %w", t.Name, err)
			}
			t.TargetEndpoint = address
		} else if err := ValidateAddressForIPStack(EffectiveIPStack(server), t.TargetEndpoint); err != nil {
			target := byID[t.TargetServerID]
			if _, reachableErr := validateReachableServerAddress(server, target, t.TargetEndpoint); reachableErr != nil {
				return model.TunnelPlan{}, fmt.Errorf("tunnel %q: %w", t.Name, reachableErr)
			}
		}
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority == out[j].Priority {
			return out[i].ID < out[j].ID
		}
		return out[i].Priority < out[j].Priority
	})
	return model.TunnelPlan{Version: version, Tunnels: out}, nil
}

func projectManagedSSHPair(t model.Tunnel, serverID int64) (model.Tunnel, bool, error) {
	var pair struct {
		ManagedPair      bool   `json:"managed_pair"`
		ClientPrivateKey string `json:"client_private_key"`
		ClientPublicKey  string `json:"client_public_key"`
		User             string `json:"user"`
		LocalForward     string `json:"local_forward"`
		PermitOpen       string `json:"permit_open"`
		ServerPort       int    `json:"server_port"`
		ManagedBy        string `json:"managed_by"`
		PathID           int64  `json:"path_id"`
		StepID           int64  `json:"step_id"`
	}
	if err := json.Unmarshal([]byte(firstNonEmpty(t.ConfigJSON, "{}")), &pair); err != nil || !pair.ManagedPair {
		return model.Tunnel{}, false, nil
	}
	if serverID != t.SourceServerID && serverID != t.TargetServerID {
		return model.Tunnel{}, false, nil
	}
	projected := t
	cfg := map[string]any{
		"managed_pair": true,
		"user":         pair.User,
		"managed_by":   pair.ManagedBy,
		"path_id":      pair.PathID,
		"step_id":      pair.StepID,
	}
	if serverID == t.SourceServerID {
		cfg["role"] = "client"
		cfg["client_private_key"] = pair.ClientPrivateKey
		cfg["local_forward"] = pair.LocalForward
	} else {
		serverPort := projected.TargetPort
		projected.SourceServerID = serverID
		projected.TargetServerID = t.SourceServerID
		projected.ListenPort = 0
		projected.TargetEndpoint = ""
		projected.TargetPort = 0
		cfg["role"] = "server"
		cfg["authorized_key"] = pair.ClientPublicKey
		cfg["permit_open"] = pair.PermitOpen
		cfg["server_port"] = serverPort
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return model.Tunnel{}, false, err
	}
	projected.ConfigJSON = string(b)
	return projected, true, nil
}

func projectManagedWireGuardPair(t model.Tunnel, serverID int64) (model.Tunnel, bool, error) {
	var pair wireGuardPairConfig
	if err := json.Unmarshal([]byte(firstNonEmpty(t.ConfigJSON, "{}")), &pair); err != nil || !pair.ManagedPair {
		return model.Tunnel{}, false, nil
	}
	if serverID != t.SourceServerID && serverID != t.TargetServerID {
		return model.Tunnel{}, false, nil
	}
	projected := t
	sourceAddress, targetAddress := pair.SourceAddress, pair.TargetAddress
	sourcePeer, targetPeer := prefixHost(targetAddress)+"/32", prefixHost(sourceAddress)+"/32"
	if pair.usesTunnelAddresses() {
		if err := validateWireGuardPairEndpoints(t); err != nil {
			return model.Tunnel{}, false, err
		}
		sourceAddress, targetAddress = t.LocalAddress, t.PeerAddress
		source, _ := netip.ParsePrefix(sourceAddress)
		target, _ := netip.ParsePrefix(targetAddress)
		sourcePeer = netip.PrefixFrom(target.Addr(), target.Addr().BitLen()).String()
		targetPeer = netip.PrefixFrom(source.Addr(), source.Addr().BitLen()).String()
	} else {
		projected.ListenPort = 0
	}
	cfg := map[string]any{
		"persistent_keepalive": pair.PersistentKeepalive,
		"mtu":                  EffectiveWireGuardTunnelMTU(pair.MTU),
	}
	if serverID == t.SourceServerID {
		projected.LocalAddress = sourceAddress
		projected.PeerAddress = sourcePeer
		cfg["private_key"] = pair.SourcePrivateKey
		cfg["peer_public_key"] = pair.TargetPublicKey
		cfg["allowed_ips"] = []string{projected.PeerAddress}
	} else {
		projected.SourceServerID = serverID
		projected.TargetServerID = t.SourceServerID
		projected.LocalAddress = targetAddress
		projected.PeerAddress = targetPeer
		projected.ListenPort = t.TargetPort
		projected.TargetEndpoint = ""
		projected.TargetPort = 0
		cfg["private_key"] = pair.TargetPrivateKey
		cfg["peer_public_key"] = pair.SourcePublicKey
		cfg["allowed_ips"] = []string{projected.PeerAddress}
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return model.Tunnel{}, false, err
	}
	projected.ConfigJSON = string(b)
	return projected, true, nil
}

func normalizeProjectedWireGuardTunnel(t model.Tunnel) (model.Tunnel, error) {
	if err := validateWireGuardTunnelConfig(t); err != nil {
		return model.Tunnel{}, err
	}
	var cfg struct {
		PrivateKey          string   `json:"private_key"`
		PeerPublicKey       string   `json:"peer_public_key"`
		AllowedIPs          []string `json:"allowed_ips,omitempty"`
		PersistentKeepalive int      `json:"persistent_keepalive"`
		MTU                 int      `json:"mtu,omitempty"`
	}
	if err := json.Unmarshal([]byte(firstNonEmpty(t.ConfigJSON, "{}")), &cfg); err != nil {
		return model.Tunnel{}, err
	}
	rendered := map[string]any{
		"private_key":          cfg.PrivateKey,
		"peer_public_key":      cfg.PeerPublicKey,
		"persistent_keepalive": cfg.PersistentKeepalive,
		"mtu":                  EffectiveWireGuardTunnelMTU(cfg.MTU),
	}
	if len(cfg.AllowedIPs) > 0 {
		rendered["allowed_ips"] = cfg.AllowedIPs
	}
	b, err := json.Marshal(rendered)
	if err != nil {
		return model.Tunnel{}, err
	}
	t.ConfigJSON = string(b)
	return t, nil
}

// BuildTunnelVerifyTargets extracts the peer service endpoints this server's
// generated sing-box configuration dials across active WireGuard tunnels so
// Agent can verify handshake, route, and peer service reachability before
// switching proxy traffic onto the tunnel.
func BuildTunnelVerifyTargets(plan model.TunnelPlan, coreConfigJSON string) []model.TunnelVerifyTarget {
	if len(plan.Tunnels) == 0 || strings.TrimSpace(coreConfigJSON) == "" {
		return nil
	}
	tunnelsByPeer := map[netip.Addr][]model.Tunnel{}
	for _, tunnel := range plan.Tunnels {
		if !tunnel.Enabled || tunnel.Type != model.TunnelTypeWireGuard {
			continue
		}
		if strings.TrimSpace(tunnel.TargetEndpoint) == "" || tunnel.TargetPort <= 0 {
			continue
		}
		peerAddr, err := parseTunnelPeerAddr(tunnel.PeerAddress)
		if err != nil {
			continue
		}
		tunnelsByPeer[peerAddr] = append(tunnelsByPeer[peerAddr], tunnel)
	}
	if len(tunnelsByPeer) == 0 {
		return nil
	}
	var root struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(coreConfigJSON), &root); err != nil || len(root.Outbounds) == 0 {
		return nil
	}
	type targetKey struct {
		tunnelID int64
		address  string
		port     int
		network  string
	}
	seen := map[targetKey]model.TunnelVerifyTarget{}
	for _, outbound := range root.Outbounds {
		serverHost := strings.TrimSpace(stringValue(outbound, "server", ""))
		if serverHost == "" {
			continue
		}
		addr, err := netip.ParseAddr(strings.Trim(serverHost, "[]"))
		if err != nil {
			continue
		}
		matched := tunnelsByPeer[addr]
		if len(matched) == 0 {
			continue
		}
		port := intValueFromMap(outbound, "server_port", 0)
		if port <= 0 || port > 65535 {
			continue
		}
		outboundType := strings.ToLower(strings.TrimSpace(stringValue(outbound, "type", "")))
		network := tunnelVerifyNetworkForOutbound(outboundType, outbound)
		for _, tunnel := range matched {
			key := targetKey{tunnelID: tunnel.ID, address: addr.String(), port: port, network: network}
			if _, exists := seen[key]; !exists {
				seen[key] = model.TunnelVerifyTarget{
					TunnelID: tunnel.ID,
					Address:  addr.String(),
					Port:     port,
					Network:  network,
					Protocol: outboundType,
				}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]model.TunnelVerifyTarget, 0, len(seen))
	for _, item := range seen {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TunnelID != out[j].TunnelID {
			return out[i].TunnelID < out[j].TunnelID
		}
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Network < out[j].Network
	})
	return out
}

func parseTunnelPeerAddr(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return prefix.Addr(), nil
	}
	return netip.ParseAddr(raw)
}

func tunnelVerifyNetworkForOutbound(outboundType string, outbound map[string]any) string {
	switch outboundType {
	case "hysteria2", "hy2", "tuic":
		return "udp"
	case "mieru":
		if strings.EqualFold(strings.TrimSpace(stringValue(outbound, "transport", "")), "udp") {
			return "udp"
		}
		return "tcp"
	case "shadowsocks":
		if strings.EqualFold(strings.TrimSpace(stringValue(outbound, "network", "")), "udp") {
			return "udp"
		}
		return "tcp"
	default:
		return "tcp"
	}
}
