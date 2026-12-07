package controller

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/core"
)

const (
	settingOProtoCold   = "oproto_cold_0rtt_enabled"
	settingOProtoLinks  = "oproto_links"
	oprotoStoredLinks   = "oproto_private_links"
	oprotoAuthorityURL  = "/api/v1/agent/oproto"
	oprotoLeaseTTL      = 15 * time.Second
	oprotoLongPollHold  = 2 * time.Second
	oprotoRollbackCheck = 250 * time.Millisecond
)

type oprotoShaping struct {
	DynamicRecord      *bool  `json:"dynamic_record,omitempty"`
	MinRecordSize      int    `json:"min_record_size,omitempty"`
	MaxRecordSize      int    `json:"max_record_size,omitempty"`
	PaddingMode        string `json:"padding_mode,omitempty"`
	MaxPadBytes        int    `json:"max_pad_bytes,omitempty"`
	MaxOverheadPercent int    `json:"max_overhead_percent,omitempty"`
	PacingMaxDelayMs   int    `json:"pacing_max_delay_ms,omitempty"`
	TargetRateKBps     int    `json:"target_rate_kbps,omitempty"`
}

type oprotoLink struct {
	Name           string         `json:"name"`
	SenderID       int64          `json:"sender_server_id"`
	ReceiverID     int64          `json:"receiver_server_id"`
	SourcePort     uint16         `json:"source_port,omitempty"`
	SourceInbounds []string       `json:"source_inbounds,omitempty"`
	Receiver       string         `json:"receiver"`
	ReceiveListen  string         `json:"receive_listen"`
	Target         string         `json:"target,omitempty"`
	Targets        []string       `json:"targets,omitempty"`
	DenyTargets    []string       `json:"deny_targets,omitempty"`
	AllowPrivate   bool           `json:"allow_private,omitempty"`
	NextLink       string         `json:"next_link,omitempty"`
	Mux            string         `json:"mux,omitempty"`
	MaxLinks       int            `json:"max_links,omitempty"`
	UDP            string         `json:"udp,omitempty"`
	QuicMode       string         `json:"quic_mode,omitempty"`
	Shaping        *oprotoShaping `json:"shaping,omitempty"`
}

type oprotoLinkSet struct {
	Generation string       `json:"generation"`
	Links      []oprotoLink `json:"links"`
}

type oprotoAuthority struct {
	mu         sync.Mutex
	policyJSON string
	generation string
	handles    map[[8]byte]struct{}
	bootEpochs map[[8]byte][16]byte
	enabled    bool
	epoch      [16]byte
	seq        uint64
	wake       chan struct{}
	fencePath  string
	floor      string
	lastWall   time.Time
}

type oprotoAuthorityReply struct {
	Seq             uint64 `json:"seq"`
	Cold0RTTEnabled bool   `json:"cold_0rtt_enabled"`
	LinkEpoch       string `json:"link_epoch,omitempty"`
	LeaseTTLMs      int64  `json:"lease_ttl_ms"`
}

var (
	oprotoLinkName   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	oprotoInboundTag = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

func (a *oprotoAuthority) wakeChanLocked() chan struct{} {
	if a.wake == nil {
		a.wake = make(chan struct{})
	}
	return a.wake
}

func (a *oprotoAuthority) notifyLocked() {
	a.seq++
	if a.wake != nil {
		close(a.wake)
		a.wake = make(chan struct{})
	}
}

func readOProtoLinkSet(raw string) (oprotoLinkSet, error) {
	set := oprotoLinkSet{Links: []oprotoLink{}}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &set); err != nil {
			return set, err
		}
	}
	return set, nil
}

func oprotoAddress(value string) (netip.AddrPort, bool) {
	address, err := netip.ParseAddrPort(value)
	return address, err == nil && address.Port() != 0 && address.Addr().Zone() == ""
}

func validateOProtoTargetRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 300 {
		return "", errors.New("invalid OProto target rule")
	}
	if s == "*" {
		return "*:*", nil
	}
	var hostPart, portPart string
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end <= 1 || end+2 > len(s) || s[end+1] != ':' {
			return "", fmt.Errorf("invalid OProto target rule %q", raw)
		}
		hostPart, portPart = s[1:end], s[end+2:]
	} else if slash := strings.IndexByte(s, '/'); slash >= 0 {
		rest := s[slash+1:]
		colon := strings.IndexByte(rest, ':')
		if colon < 0 {
			return "", fmt.Errorf("OProto CIDR target rule %q requires a port", raw)
		}
		hostPart, portPart = s[:slash+1+colon], rest[colon+1:]
	} else {
		colon := strings.LastIndexByte(s, ':')
		if colon <= 0 || strings.Count(s[:colon], ":") > 0 {
			return "", fmt.Errorf("invalid OProto target rule %q", raw)
		}
		hostPart, portPart = s[:colon], s[colon+1:]
	}
	if portPart != "*" {
		if left, right, ok := strings.Cut(portPart, "-"); ok {
			a, e1 := strconv.ParseUint(left, 10, 16)
			b, e2 := strconv.ParseUint(right, 10, 16)
			if e1 != nil || e2 != nil || a == 0 || b == 0 || a > b {
				return "", fmt.Errorf("invalid OProto target port range in %q", raw)
			}
		} else {
			p, err := strconv.ParseUint(portPart, 10, 16)
			if err != nil || p == 0 {
				return "", fmt.Errorf("invalid OProto target port in %q", raw)
			}
		}
	}
	if hostPart == "*" {
		return "*:" + portPart, nil
	}
	if strings.Contains(hostPart, "/") {
		prefix, err := netip.ParsePrefix(hostPart)
		if err != nil || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
			return "", fmt.Errorf("invalid OProto CIDR rule %q", raw)
		}
		return prefix.Masked().String() + ":" + portPart, nil
	}
	if ip, err := netip.ParseAddr(hostPart); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("invalid OProto IP rule %q", raw)
		}
		ip = ip.Unmap()
		if ip.Is6() {
			return "[" + ip.String() + "]:" + portPart, nil
		}
		return ip.String() + ":" + portPart, nil
	}
	hostPart = strings.ToLower(hostPart)
	checkHost := hostPart
	if strings.HasPrefix(checkHost, "*.") {
		checkHost = checkHost[2:]
	}
	if len(checkHost) == 0 || len(checkHost) > 253 {
		return "", fmt.Errorf("invalid OProto domain rule %q", raw)
	}
	for _, label := range strings.Split(checkHost, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid OProto domain label in %q", raw)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("invalid OProto domain character in %q", raw)
			}
		}
	}
	return hostPart + ":" + portPart, nil
}

func validateOProtoShaping(sh *oprotoShaping) error {
	if sh == nil {
		return nil
	}
	maxRec := 65400
	if sh.MaxRecordSize != 0 {
		if sh.MaxRecordSize < 1024 || sh.MaxRecordSize > 65400 {
			return errors.New("OProto shaping max_record_size must be between 1024 and 65400")
		}
		maxRec = sh.MaxRecordSize
	}
	if sh.MinRecordSize != 0 && (sh.MinRecordSize < 512 || sh.MinRecordSize > maxRec) {
		return errors.New("OProto shaping min_record_size is out of range")
	}
	switch sh.PaddingMode {
	case "", "off", "random", "bucket":
	default:
		return errors.New("OProto shaping padding_mode must be off, random, or bucket")
	}
	if sh.MaxPadBytes < 0 || sh.MaxPadBytes > 2048 {
		return errors.New("OProto shaping max_pad_bytes must be between 0 and 2048")
	}
	if sh.MaxOverheadPercent != 0 && (sh.MaxOverheadPercent < 1 || sh.MaxOverheadPercent > 50) {
		return errors.New("OProto shaping max_overhead_percent must be between 1 and 50")
	}
	if sh.PacingMaxDelayMs < 0 || sh.PacingMaxDelayMs > 25 {
		return errors.New("OProto shaping pacing_max_delay_ms must be between 0 and 25")
	}
	if sh.TargetRateKBps < 0 || sh.TargetRateKBps > 10_000_000 {
		return errors.New("OProto shaping target_rate_kbps is out of range")
	}
	return nil
}

func oprotoLocalHops(links []oprotoLink) map[[2]int64]oprotoLink {
	out := make(map[[2]int64]oprotoLink, len(links))
	for _, link := range links {
		if link.SourcePort != 0 {
			out[[2]int64{link.SenderID, int64(link.SourcePort)}] = link
		}
	}
	return out
}

func oprotoLinksByName(links []oprotoLink) map[string]oprotoLink {
	out := make(map[string]oprotoLink, len(links))
	for _, link := range links {
		out[link.Name] = link
	}
	return out
}

func oprotoNextHop(byName map[string]oprotoLink, local map[[2]int64]oprotoLink, link oprotoLink) (oprotoLink, bool) {
	if link.NextLink != "" {
		next, ok := byName[link.NextLink]
		return next, ok
	}
	if link.Target == "" {
		return oprotoLink{}, false
	}
	target, ok := oprotoAddress(link.Target)
	if !ok || target.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return oprotoLink{}, false
	}
	next, ok := local[[2]int64{link.ReceiverID, int64(target.Port())}]
	return next, ok
}

func (s *Server) prepareOProtoSettings(ctx context.Context, fields map[string]json.RawMessage, values map[string]string, apply bool) error {
	if raw, ok := fields[settingOProtoCold]; ok {
		var enabled *bool
		if json.Unmarshal(raw, &enabled) != nil || enabled == nil {
			return errors.New("oproto_cold_0rtt_enabled must be a boolean")
		}
		values[settingOProtoCold] = strconv.FormatBool(*enabled)
	}
	raw, ok := fields[settingOProtoLinks]
	if !ok {
		return nil
	}
	var links []oprotoLink
	if err := strictAutomationInput(raw, &links); err != nil || links == nil || len(links) > 64 {
		return errors.New("oproto_links must be an array of at most 64 managed links")
	}
	names := map[string]bool{}
	ports := map[[2]int64]bool{}
	referencedNext := map[string]bool{}
	for _, link := range links {
		if link.NextLink != "" {
			referencedNext[link.NextLink] = true
		}
	}
	for i := range links {
		link := &links[i]
		receiver, receiverOK := oprotoAddress(link.Receiver)
		listen, listenErr := netip.ParseAddr(link.ReceiveListen)
		if !oprotoLinkName.MatchString(link.Name) || names[link.Name] ||
			link.SenderID <= 0 || link.ReceiverID <= 0 || link.SenderID == link.ReceiverID ||
			!receiverOK || receiver.Addr().IsUnspecified() || receiver.Addr().IsMulticast() ||
			listenErr != nil || listen.Zone() != "" || listen.IsMulticast() || listen.Is4In6() {
			return fmt.Errorf("invalid OProto link at position %d", i+1)
		}
		if link.SourcePort == 0 && len(link.SourceInbounds) == 0 && !referencedNext[link.Name] {
			return fmt.Errorf("OProto link %q requires source_port, source_inbounds, or an upstream next_link", link.Name)
		}
		if link.Target == "" && len(link.Targets) == 0 {
			return fmt.Errorf("OProto link %q requires target or targets", link.Name)
		}
		if link.SourcePort != 0 && link.Target == "" {
			return fmt.Errorf("OProto link %q with source_port requires a fixed target", link.Name)
		}
		if link.Target != "" {
			target, targetOK := oprotoAddress(link.Target)
			if !targetOK || target.Addr().IsUnspecified() || target.Addr().IsMulticast() {
				return fmt.Errorf("invalid OProto target on link %q", link.Name)
			}
			link.Target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port()).String()
		}
		if len(link.Targets) > 64 || len(link.DenyTargets) > 64 || len(link.SourceInbounds) > 32 {
			return fmt.Errorf("OProto link %q exceeds policy list limits", link.Name)
		}
		for idx, item := range link.Targets {
			norm, err := validateOProtoTargetRule(item)
			if err != nil {
				return fmt.Errorf("OProto link %q: %w", link.Name, err)
			}
			link.Targets[idx] = norm
		}
		for idx, item := range link.DenyTargets {
			norm, err := validateOProtoTargetRule(item)
			if err != nil {
				return fmt.Errorf("OProto link %q deny_targets: %w", link.Name, err)
			}
			link.DenyTargets[idx] = norm
		}
		seenInbounds := map[string]bool{}
		for idx, tag := range link.SourceInbounds {
			tag = strings.TrimSpace(tag)
			if !oprotoInboundTag.MatchString(tag) || seenInbounds[tag] {
				return fmt.Errorf("OProto link %q has invalid or duplicate source_inbound %q", link.Name, tag)
			}
			seenInbounds[tag] = true
			link.SourceInbounds[idx] = tag
		}
		switch link.Mux {
		case "", "auto", "on", "off":
		default:
			return fmt.Errorf("OProto link %q has invalid mux mode %q", link.Name, link.Mux)
		}
		if link.MaxLinks < 0 || link.MaxLinks > 32 {
			return fmt.Errorf("OProto link %q max_links must be between 0 and 32", link.Name)
		}
		switch link.UDP {
		case "", "auto", "native", "uot", "off":
		default:
			return fmt.Errorf("OProto link %q has invalid udp mode %q", link.Name, link.UDP)
		}
		switch link.QuicMode {
		case "", "allow", "reject_on_uot", "reject":
		default:
			return fmt.Errorf("OProto link %q has invalid quic_mode %q", link.Name, link.QuicMode)
		}
		if err := validateOProtoShaping(link.Shaping); err != nil {
			return fmt.Errorf("OProto link %q: %w", link.Name, err)
		}
		endpoints := [][2]int64{{link.ReceiverID, int64(receiver.Port())}}
		if link.SourcePort != 0 {
			endpoints = append(endpoints, [2]int64{link.SenderID, int64(link.SourcePort)})
		}
		for _, endpoint := range endpoints {
			if ports[endpoint] {
				return fmt.Errorf("OProto link %q reuses a node listen port", link.Name)
			}
			ports[endpoint] = true
		}
		for _, serverID := range []int64{link.SenderID, link.ReceiverID} {
			if server, err := s.store.GetServer(ctx, serverID); err != nil || server == nil {
				return fmt.Errorf("OProto link %q references an unavailable node", link.Name)
			}
		}
		names[link.Name] = true
		link.Receiver = netip.AddrPortFrom(receiver.Addr().Unmap(), receiver.Port()).String()
		link.ReceiveListen = listen.String()
	}
	byName := oprotoLinksByName(links)
	for _, link := range links {
		if link.NextLink != "" {
			next, ok := byName[link.NextLink]
			if !ok {
				return fmt.Errorf("OProto link %q references unknown next_link %q", link.Name, link.NextLink)
			}
			if next.SenderID != link.ReceiverID {
				return fmt.Errorf("OProto link %q next_link %q sender node does not match receiver node", link.Name, link.NextLink)
			}
		}
	}
	local := oprotoLocalHops(links)
	for _, link := range links {
		seen := map[string]bool{link.Name: true}
		for next, exists := oprotoNextHop(byName, local, link); exists; next, exists = oprotoNextHop(byName, local, next) {
			if seen[next.Name] {
				return fmt.Errorf("OProto link %q belongs to a forwarding cycle", link.Name)
			}
			seen[next.Name] = true
		}
	}
	if len(links) > 0 {
		base, err := s.publicBaseURL(ctx)
		if err != nil || !strings.HasPrefix(base, "https://") {
			return errors.New("managed OProto links require an HTTPS controller_url")
		}
	}
	if apply {
		generation := make([]byte, 32)
		if _, err := rand.Read(generation); err != nil {
			return err
		}
		value, err := json.Marshal(oprotoLinkSet{Generation: hex.EncodeToString(generation), Links: links})
		if err != nil {
			return err
		}
		values[oprotoStoredLinks] = string(value)
	}
	return nil
}

func (s *Server) saveOProtoSettings(ctx context.Context, updates map[string]string) error {
	_, switchChanged := updates[settingOProtoCold]
	_, linksChanged := updates[oprotoStoredLinks]
	if !switchChanged && !linksChanged {
		return s.store.SetSettings(ctx, updates)
	}
	s.oproto.mu.Lock()
	defer s.oproto.mu.Unlock()
	if linksChanged {
		next, err := readOProtoLinkSet(updates[oprotoStoredLinks])
		if err != nil {
			return err
		}
		if err := s.oproto.persistFloor(next.Generation); err != nil {
			return err
		}
	}
	if err := s.store.SetSettings(ctx, updates); err != nil {
		return err
	}
	s.oproto.epoch = [16]byte{}
	if linksChanged {
		s.oproto.bootEpochs = nil
	}
	s.oproto.notifyLocked()
	return nil
}

// ConfigureOProtoFence loads the receive-generation floor outside Controller
// backups. It must be initialized before accepting requests.
func (s *Server) ConfigureOProtoFence(path string) error {
	s.oproto.fencePath = path
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if decoded, err := hex.DecodeString(string(raw)); err != nil || len(decoded) != 32 {
		return errors.New("invalid OProto generation floor")
	}
	s.oproto.floor = string(raw)
	return nil
}

func (a *oprotoAuthority) persistFloor(generation string) error {
	if a.fencePath == "" {
		return errors.New("OProto receive-generation floor path is unavailable")
	}
	dir, err := os.Open(filepath.Dir(a.fencePath))
	if err != nil {
		return err
	}
	defer dir.Close()
	output, err := os.CreateTemp(dir.Name(), ".oproto-floor-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	_, writeErr := io.WriteString(output, generation)
	syncErr := output.Sync()
	if err := errors.Join(writeErr, syncErr, output.Close()); err != nil {
		return err
	}
	if err := os.Rename(output.Name(), a.fencePath); err != nil {
		return err
	}
	// If the database write fails, accepting the previous generation would
	// defeat the independent rollback fence.
	a.floor = generation
	a.epoch = [16]byte{}
	return dir.Sync()
}

func oprotoMAC(secret, domain string, data []byte) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(data)
	return h.Sum(nil)
}

func (s *Server) oprotoCredential(set oprotoLinkSet, link oprotoLink) (string, [8]byte) {
	info := []byte(set.Generation + "/" + link.Name)
	first := oprotoMAC(s.sessionSecret, "OProto Controller v1 credential", info)
	identities := oprotoMAC(s.sessionSecret, "OProto Controller v1 peer IDs", info)
	route := binary.BigEndian.Uint64(first[24:32]) | 1
	grant := binary.BigEndian.Uint64(identities[24:32]) | 1
	wire := append([]byte{1}, first[:24]...)
	wire = append(wire, identities...)
	wire = binary.BigEndian.AppendUint64(wire, route)
	wire = binary.BigEndian.AppendUint64(wire, grant)
	return base64.RawURLEncoding.EncodeToString(wire), [8]byte(first[:8])
}

func (s *Server) oprotoToken(handle [8]byte, role byte) string {
	value := append([]byte{role}, handle[:]...)
	value = append(value, oprotoMAC(s.sessionSecret, "OProto Controller v1 authority", value)...)
	return base64.RawURLEncoding.EncodeToString(value)
}

func (s *Server) oprotoLinkEpoch(controllerEpoch, bootEpoch [16]byte, handle [8]byte) string {
	var data [40]byte
	copy(data[0:16], controllerEpoch[:])
	copy(data[16:32], bootEpoch[:])
	copy(data[32:40], handle[:])
	mac := oprotoMAC(s.sessionSecret, "OProto Controller v1 link epoch", data[:])
	return hex.EncodeToString(mac[:16])
}

func oprotoShapingMap(sh *oprotoShaping) map[string]any {
	if sh == nil {
		return nil
	}
	out := map[string]any{}
	if sh.DynamicRecord != nil {
		out["dynamic_record"] = *sh.DynamicRecord
	}
	if sh.MinRecordSize != 0 {
		out["min_record_size"] = sh.MinRecordSize
	}
	if sh.MaxRecordSize != 0 {
		out["max_record_size"] = sh.MaxRecordSize
	}
	if sh.PaddingMode != "" {
		out["padding_mode"] = sh.PaddingMode
	}
	if sh.MaxPadBytes != 0 {
		out["max_pad_bytes"] = sh.MaxPadBytes
	}
	if sh.MaxOverheadPercent != 0 {
		out["max_overhead_percent"] = sh.MaxOverheadPercent
	}
	if sh.PacingMaxDelayMs != 0 {
		out["pacing_max_delay_ms"] = sh.PacingMaxDelayMs
	}
	if sh.TargetRateKBps != 0 {
		out["target_rate_kbps"] = sh.TargetRateKBps
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) managedOProtoConfig(ctx context.Context, serverID int64, value string) (string, error) {
	s.oproto.mu.Lock()
	defer s.oproto.mu.Unlock()
	raw, err := s.store.GetSetting(ctx, oprotoStoredLinks)
	if err != nil || raw == "" {
		return value, err
	}
	set, err := readOProtoLinkSet(raw)
	if err != nil {
		return "", err
	}
	var config core.SingBoxConfig
	var injected []map[string]any
	loaded := false
	local := oprotoLocalHops(set.Links)
	byName := oprotoLinksByName(set.Links)
	for _, link := range set.Links {
		if link.SenderID != serverID && link.ReceiverID != serverID {
			continue
		}
		if set.Generation == "" || set.Generation != s.oproto.floor {
			return "", errors.New("OProto receive generation rolled back; save the managed links to issue new credentials")
		}
		base, err := s.publicBaseURL(ctx)
		u, parseErr := url.Parse(base)
		if err != nil || parseErr != nil || u.Scheme != "https" {
			return "", errors.New("managed OProto links require an HTTPS controller_url")
		}
		if !loaded {
			if err := json.Unmarshal([]byte(value), &config); err != nil {
				return "", err
			}
			loaded = true
		}
		remote, _ := oprotoAddress(link.Receiver)
		tag := "oproto-" + link.Name
		credential, handle := s.oprotoCredential(set, link)
		authority := map[string]any{"url": strings.TrimRight(base, "/") + oprotoAuthorityURL}
		shaping := oprotoShapingMap(link.Shaping)
		udpMode := link.UDP
		if udpMode == "" {
			udpMode = "auto"
		}
		if link.SenderID == serverID {
			authority["token"] = s.oprotoToken(handle, 's')
			outbound := map[string]any{
				"type": "oproto", "tag": tag + "-send",
				"transport": "tcp", "credential": credential, "managed": authority, "udp": udpMode,
				"server": remote.Addr().String(), "server_port": int(remote.Port()),
			}
			if link.Mux != "" {
				outbound["mux"] = link.Mux
			}
			if link.MaxLinks > 0 {
				outbound["max_links"] = link.MaxLinks
			}
			if link.QuicMode != "" {
				outbound["quic_mode"] = link.QuicMode
			}
			if shaping != nil {
				outbound["shaping"] = shaping
			}
			config.Outbounds = append(config.Outbounds, outbound)
			if link.SourcePort != 0 {
				target, _ := oprotoAddress(link.Target)
				config.Inbounds = append(config.Inbounds, map[string]any{
					"type": "oproto-entry", "tag": tag + "-entry",
					"listen": "127.0.0.1", "listen_port": int(link.SourcePort),
				})
				injected = append(injected, map[string]any{
					"inbound": []string{tag + "-entry"}, "action": "route", "outbound": tag + "-send",
					"override_address": target.Addr().String(), "override_port": int(target.Port()),
				})
			}
			if len(link.SourceInbounds) > 0 {
				rule := map[string]any{
					"inbound": link.SourceInbounds, "action": "route", "outbound": tag + "-send",
				}
				if link.Target != "" && len(link.Targets) == 0 {
					target, _ := oprotoAddress(link.Target)
					rule["override_address"] = target.Addr().String()
					rule["override_port"] = int(target.Port())
				}
				injected = append(injected, rule)
			}
		} else {
			authority["token"] = s.oprotoToken(handle, 'r')
			peer := map[string]any{"credential": credential}
			if link.Target != "" {
				peer["target"] = link.Target
			}
			if len(link.Targets) > 0 {
				peer["targets"] = link.Targets
			}
			if len(link.DenyTargets) > 0 {
				peer["deny_targets"] = link.DenyTargets
			}
			if link.AllowPrivate {
				peer["allow_private"] = true
			}
			inbound := map[string]any{
				"type": "oproto", "tag": tag + "-recv",
				"transport": "tcp", "listen": link.ReceiveListen, "listen_port": int(remote.Port()),
				"native_udp": udpMode != "off" && udpMode != "uot",
				"managed":    authority,
				"tcp_peers":  []map[string]any{peer},
			}
			if shaping != nil {
				inbound["shaping"] = shaping
			}
			config.Inbounds = append(config.Inbounds, inbound)
			rule := map[string]any{"inbound": []string{tag + "-recv"}, "action": "route", "outbound": "direct"}
			if next, ok := oprotoNextHop(byName, local, link); ok {
				rule["outbound"] = "oproto-" + next.Name + "-send"
				if next.Target != "" && len(next.Targets) == 0 {
					destination, _ := oprotoAddress(next.Target)
					rule["override_address"], rule["override_port"] = destination.Addr().String(), int(destination.Port())
				}
			}
			injected = append(injected, rule)
		}
	}
	if !loaded {
		return value, nil
	}
	if len(injected) > 0 {
		if rules, ok := config.Route["rules"].([]any); ok {
			for _, rule := range rules {
				item, ok := rule.(map[string]any)
				if !ok {
					return "", errors.New("invalid generated route")
				}
				injected = append(injected, item)
			}
		}
		config.Route["rules"] = injected
	}
	if err := core.ValidateGeneratedSingBoxConfig(config); err != nil {
		return "", err
	}
	result, err := json.Marshal(config)
	return string(result), err
}

func (s *Server) refreshOProtoPolicyLocked(ctx context.Context) (int, error) {
	a := &s.oproto
	raw, enabled, err := s.store.GetSettingPair(ctx, oprotoStoredLinks, settingOProtoCold)
	if err != nil {
		return http.StatusServiceUnavailable, err
	}
	changed := false
	if raw != a.policyJSON {
		set, err := readOProtoLinkSet(raw)
		if err != nil {
			return http.StatusServiceUnavailable, err
		}
		if set.Generation == "" || set.Generation != a.floor {
			a.generation = ""
			a.handles = nil
			a.bootEpochs = nil
			a.epoch = [16]byte{}
			a.notifyLocked()
			return http.StatusForbidden, errors.New("OProto generation rolled back")
		}
		handles := make(map[[8]byte]struct{}, len(set.Links))
		for _, link := range set.Links {
			_, candidate := s.oprotoCredential(set, link)
			handles[candidate] = struct{}{}
		}
		a.policyJSON, a.generation, a.handles = raw, set.Generation, handles
		a.bootEpochs = make(map[[8]byte][16]byte)
		a.epoch = [16]byte{}
		changed = true
	}
	if a.generation == "" || a.generation != a.floor {
		return http.StatusForbidden, errors.New("OProto generation invalid")
	}
	now := time.Now()
	wall := now.Round(0)
	enabledBool := enabled == "true"
	if a.epoch == [16]byte{} || a.enabled != enabledBool || (!a.lastWall.IsZero() && wall.Before(a.lastWall)) {
		if _, err := rand.Read(a.epoch[:]); err != nil {
			a.epoch = [16]byte{}
			return http.StatusServiceUnavailable, err
		}
		a.enabled = enabledBool
		changed = true
	}
	a.lastWall = wall
	if changed || a.seq == 0 {
		a.notifyLocked()
	}
	return http.StatusOK, nil
}

func (s *Server) agentOProto(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var command struct {
		Operation string `json:"operation"`
		Handle    string `json:"handle"`
		BootEpoch string `json:"boot_epoch,omitempty"`
		KnownSeq  uint64 `json:"known_seq,omitempty"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	dec.DisallowUnknownFields()
	if dec.Decode(&command) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var handle [8]byte
	if len(command.Handle) != 16 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, err := hex.Decode(handle[:], []byte(command.Handle)); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var role byte
	var bootEpoch [16]byte
	switch command.Operation {
	case "epoch":
		role = 's'
	case "sync":
		role = 'r'
		if len(command.BootEpoch) != 32 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := hex.Decode(bootEpoch[:], []byte(command.BootEpoch)); err != nil || bootEpoch == [16]byte{} {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.oprotoToken(handle, role))) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	a := &s.oproto
	deadline := time.Now().Add(oprotoLongPollHold)
	for {
		a.mu.Lock()
		status, err := s.refreshOProtoPolicyLocked(r.Context())
		if err != nil {
			a.mu.Unlock()
			w.WriteHeader(status)
			return
		}
		if _, valid := a.handles[handle]; !valid {
			a.mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if command.Operation == "sync" {
			if a.bootEpochs == nil {
				a.bootEpochs = make(map[[8]byte][16]byte)
			}
			if cur, exists := a.bootEpochs[handle]; !exists || cur != bootEpoch {
				a.bootEpochs[handle] = bootEpoch
				a.notifyLocked()
			}
		}
		if command.KnownSeq == 0 || a.seq != command.KnownSeq || !time.Now().Before(deadline) {
			reply := oprotoAuthorityReply{
				Seq:             a.seq,
				Cold0RTTEnabled: a.enabled,
				LeaseTTLMs:      oprotoLeaseTTL.Milliseconds(),
			}
			if a.enabled {
				if boot, ok := a.bootEpochs[handle]; ok {
					reply.LinkEpoch = s.oprotoLinkEpoch(a.epoch, boot, handle)
				}
			}
			a.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
			return
		}
		wake := a.wakeChanLocked()
		a.mu.Unlock()

		wait := min(time.Until(deadline), oprotoRollbackCheck)
		if wait <= 0 {
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}
