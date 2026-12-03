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
	settingOProtoCold  = "oproto_cold_0rtt_enabled"
	settingOProtoLinks = "oproto_links"
	oprotoStoredLinks  = "oproto_private_links"
	oprotoAuthorityURL = "/api/v1/agent/oproto"
)

type oprotoLink struct {
	Name          string `json:"name"`
	SenderID      int64  `json:"sender_server_id"`
	ReceiverID    int64  `json:"receiver_server_id"`
	SourcePort    uint16 `json:"source_port"`
	Receiver      string `json:"receiver"`
	ReceiveListen string `json:"receive_listen"`
	Target        string `json:"target"`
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
	enabled    bool
	epoch      [16]byte
	fencePath  string
	floor      string
	lastWall   time.Time
	lastSweep  time.Time
	accepted   map[[24]byte]int64
}

var oprotoLinkName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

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

func oprotoLocalHops(links []oprotoLink) map[[2]int64]oprotoLink {
	out := make(map[[2]int64]oprotoLink, len(links))
	for _, link := range links {
		out[[2]int64{link.SenderID, int64(link.SourcePort)}] = link
	}
	return out
}

func oprotoNextHop(local map[[2]int64]oprotoLink, link oprotoLink) (oprotoLink, bool) {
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
	for i := range links {
		link := &links[i]
		receiver, receiverOK := oprotoAddress(link.Receiver)
		target, targetOK := oprotoAddress(link.Target)
		listen, listenErr := netip.ParseAddr(link.ReceiveListen)
		if !oprotoLinkName.MatchString(link.Name) || names[link.Name] || link.SourcePort == 0 ||
			link.SenderID <= 0 || link.ReceiverID <= 0 || link.SenderID == link.ReceiverID ||
			!receiverOK || receiver.Addr().IsUnspecified() || receiver.Addr().IsMulticast() ||
			!targetOK || target.Addr().IsUnspecified() || target.Addr().IsMulticast() ||
			listenErr != nil || listen.Zone() != "" || listen.IsMulticast() || listen.Is4In6() {
			return fmt.Errorf("invalid OProto link at position %d", i+1)
		}
		for _, endpoint := range [][2]int64{{link.SenderID, int64(link.SourcePort)}, {link.ReceiverID, int64(receiver.Port())}} {
			if ports[endpoint] {
				return fmt.Errorf("OProto link %q reuses a node listen port", link.Name)
			}
			ports[endpoint] = true
			if server, err := s.store.GetServer(ctx, endpoint[0]); err != nil || server == nil {
				return fmt.Errorf("OProto link %q references an unavailable node", link.Name)
			}
		}
		names[link.Name] = true
		link.Receiver = netip.AddrPortFrom(receiver.Addr().Unmap(), receiver.Port()).String()
		link.Target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port()).String()
		link.ReceiveListen = listen.String()
	}
	local := oprotoLocalHops(links)
	for _, link := range links {
		seen := map[string]bool{link.Name: true}
		for next, exists := oprotoNextHop(local, link); exists; next, exists = oprotoNextHop(local, next) {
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
	local := oprotoLocalHops(set.Links)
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
		if len(injected) == 0 {
			if err := json.Unmarshal([]byte(value), &config); err != nil {
				return "", err
			}
		}
		remote, _ := oprotoAddress(link.Receiver)
		target, _ := oprotoAddress(link.Target)
		tag := "oproto-" + link.Name
		credential, handle := s.oprotoCredential(set, link)
		authority := map[string]any{"url": strings.TrimRight(base, "/") + oprotoAuthorityURL}
		if link.SenderID == serverID {
			authority["token"] = s.oprotoToken(handle, 's')
			config.Inbounds = append(config.Inbounds, map[string]any{"type": "oproto-entry", "tag": tag + "-entry",
				"listen": "127.0.0.1", "listen_port": int(link.SourcePort)})
			config.Outbounds = append(config.Outbounds, map[string]any{"type": "oproto", "tag": tag + "-send",
				"transport": "tcp", "credential": credential, "managed": authority, "udp": "auto",
				"server": remote.Addr().String(), "server_port": int(remote.Port())})
			injected = append(injected, map[string]any{"inbound": []string{tag + "-entry"}, "action": "route", "outbound": tag + "-send",
				"override_address": target.Addr().String(), "override_port": int(target.Port())})
		} else {
			authority["token"] = s.oprotoToken(handle, 'r')
			config.Inbounds = append(config.Inbounds, map[string]any{"type": "oproto", "tag": tag + "-recv",
				"transport": "tcp", "listen": link.ReceiveListen, "listen_port": int(remote.Port()), "native_udp": true, "managed": authority,
				"tcp_peers": []map[string]any{{"credential": credential, "target": link.Target}}})
			rule := map[string]any{"inbound": []string{tag + "-recv"}, "action": "route", "outbound": "direct"}
			if next, ok := oprotoNextHop(local, link); ok {
				destination, _ := oprotoAddress(next.Target)
				rule["outbound"] = "oproto-" + next.Name + "-send"
				rule["override_address"], rule["override_port"] = destination.Addr().String(), int(destination.Port())
			}
			injected = append(injected, rule)
		}
	}
	if len(injected) == 0 {
		return value, nil
	}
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
	if err := core.ValidateGeneratedSingBoxConfig(config); err != nil {
		return "", err
	}
	result, err := json.Marshal(config)
	return string(result), err
}

func (s *Server) agentOProto(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var command struct {
		Operation string `json:"operation"`
		Handle    string `json:"handle"`
		Epoch     string `json:"epoch,omitempty"`
		Salt      string `json:"salt,omitempty"`
		Stamp     int64  `json:"stamp,omitempty"`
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
	role := byte('r')
	switch command.Operation {
	case "epoch":
		role = 's'
	case "verify", "accept":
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
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, enabled, err := s.store.GetSettingPair(r.Context(), oprotoStoredLinks, settingOProtoCold)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if raw != a.policyJSON {
		set, err := readOProtoLinkSet(raw)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if set.Generation == "" || set.Generation != a.floor {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handles := make(map[[8]byte]struct{}, len(set.Links))
		for _, link := range set.Links {
			_, candidate := s.oprotoCredential(set, link)
			handles[candidate] = struct{}{}
		}
		a.policyJSON, a.generation, a.handles = raw, set.Generation, handles
		a.epoch = [16]byte{}
	}
	if a.generation == "" || a.generation != a.floor {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	now := time.Now()
	wall := now.Round(0)
	if a.epoch == [16]byte{} || a.enabled != (enabled == "true") || wall.Before(a.lastWall) {
		if _, err := rand.Read(a.epoch[:]); err != nil {
			a.epoch = [16]byte{}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		a.enabled = enabled == "true"
		a.accepted = make(map[[24]byte]int64)
		a.lastSweep = time.Time{}
	}
	a.lastWall = wall
	if _, valid := a.handles[handle]; !valid {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch command.Operation {
	case "verify":
		w.WriteHeader(http.StatusNoContent)
	case "epoch":
		if !a.enabled {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, hex.EncodeToString(a.epoch[:]))
	case "accept":
		if !a.enabled || command.Epoch != hex.EncodeToString(a.epoch[:]) || len(command.Salt) != 32 ||
			command.Stamp < wall.Unix()-30 || command.Stamp > wall.Unix()+30 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		var key [24]byte
		copy(key[:], handle[:])
		if _, err := hex.Decode(key[8:], []byte(command.Salt)); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if now.Sub(a.lastSweep) >= time.Second {
			for id, expires := range a.accepted {
				if wall.Unix() > expires {
					delete(a.accepted, id)
				}
			}
			a.lastSweep = now
		}
		if _, exists := a.accepted[key]; exists || len(a.accepted) >= 65536 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		a.accepted[key] = command.Stamp + 30
		w.WriteHeader(http.StatusNoContent)
	}
}
