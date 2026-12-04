package controller

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

func TestOProtoControllerToKernelColdTCP(t *testing.T) {
	kernel := os.Getenv("OBOARD_TEST_OPROTO_KERNEL")
	if kernel == "" {
		t.Skip("set OBOARD_TEST_OPROTO_KERNEL to the built oboard-sb binary")
	}
	s, link, _ := newOProtoTest(t)
	ctx := t.Context()

	type pollEvent struct {
		op    string
		reply oprotoAuthorityReply
		code  int
	}
	polls := make(chan pollEvent, 64)
	var authorityCalls atomic.Uint64
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var req struct {
			Operation string `json:"operation"`
		}
		_ = json.Unmarshal(body, &req)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		authorityCalls.Add(1)
		var reply oprotoAuthorityReply
		if rec.Code == http.StatusOK {
			_ = json.Unmarshal(rec.Body.Bytes(), &reply)
		}
		select {
		case polls <- pollEvent{op: req.Operation, reply: reply, code: rec.Code}:
		default:
		}
		for key, value := range rec.Header() {
			w.Header()[key] = value
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer authority.Close()
	if err := s.store.SetSetting(ctx, "controller_url", authority.URL); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate().Raw})
	target := oprotoTestListen(t, "127.0.0.1:0")
	received := make(chan struct{}, 8)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			received <- struct{}{}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	link.Target = target.Addr().String()
	source := oprotoTestListen(t, "127.0.0.1:0")
	link.SourcePort = uint16(source.Addr().(*net.TCPAddr).Port)
	sourceAddress := source.Addr().String()
	_ = source.Close()
	relay := oprotoTestListen(t, "127.0.0.1:0")
	link.Receiver = relay.Addr().String()
	receiverAddress := fmt.Sprintf("[::1]:%d", relay.Addr().(*net.TCPAddr).Port)
	initial := putOProtoTestLink(t, s, link)
	base := `{"log":{"level":"debug"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"dns":{"servers":[{"type":"local","tag":"resolver"}],"final":"resolver"}}`
	configFor := func(id int64) string {
		raw, err := s.managedOProtoConfig(ctx, id, base)
		if err != nil {
			t.Fatal(err)
		}
		return oprotoTestInjectCA(t, raw, ca, false)
	}
	receiverConfig, senderConfig := configFor(link.ReceiverID), configFor(link.SenderID)
	oprotoTestKernel(t, kernel, receiverConfig, receiverAddress)
	noTarget := func() {
		t.Helper()
		select {
		case <-received:
			t.Fatal("unexpected target execution")
		case <-time.After(150 * time.Millisecond):
		}
	}
	expectTarget := func() {
		t.Helper()
		select {
		case <-received:
		case <-time.After(2 * time.Second):
			t.Fatal("target was not reached")
		}
	}
	run := func(early bool) []byte {
		t.Helper()
		for len(polls) > 0 {
			<-polls
		}
		setOProtoTestCold(t, s, early)
		stop := oprotoTestKernel(t, kernel, senderConfig, sourceAddress)
		defer stop()
		var rxSynced, txSynced bool
		deadline := time.After(5 * time.Second)
		for !(rxSynced && txSynced) {
			select {
			case ev := <-polls:
				if ev.code != http.StatusOK {
					continue
				}
				if ev.op == "sync" && ev.reply.Cold0RTTEnabled == early && (!early || ev.reply.LinkEpoch != "") {
					rxSynced = true
				}
				if ev.op == "epoch" && ev.reply.Cold0RTTEnabled == early && (!early || ev.reply.LinkEpoch != "") {
					txSynced = true
				}
			case <-deadline:
				t.Fatalf("did not synchronize cold=%t state (rx=%t tx=%t)", early, rxSynced, txSynced)
			}
		}
		time.Sleep(25 * time.Millisecond)
		callsBefore := authorityCalls.Load()

		flight := make(chan []byte, 1)
		release := make(chan struct{})
		var once sync.Once
		unblock := func() { once.Do(func() { close(release) }) }
		defer unblock()
		go func() {
			client, err := relay.Accept()
			if err != nil {
				return
			}
			defer client.Close()
			server, err := net.DialTimeout("tcp", receiverAddress, time.Second)
			if err != nil {
				return
			}
			defer server.Close()
			var mu sync.Mutex
			var collected []byte
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					var chunk [8192]byte
					n, err := client.Read(chunk[:])
					if n > 0 {
						mu.Lock()
						collected = append(collected, chunk[:n]...)
						mu.Unlock()
						if _, err := server.Write(chunk[:n]); err != nil {
							return
						}
					}
					if err != nil {
						_ = server.(*net.TCPConn).CloseWrite()
						return
					}
				}
			}()
			defer func() { _ = client.Close(); _ = server.Close(); <-done }()
			first := make([]byte, 64)
			if _, err := io.ReadFull(server, first); err != nil {
				return
			}
			mu.Lock()
			flight <- append([]byte(nil), collected...)
			mu.Unlock()
			<-release
			if _, err := client.Write(first); err != nil {
				return
			}
			_, _ = io.Copy(client, server)
		}()
		app, err := net.DialTimeout("tcp", sourceAddress, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		_ = app.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(app, "test payload"); err != nil {
			t.Fatal(err)
		}
		var packet []byte
		select {
		case packet = <-flight:
		case <-time.After(4 * time.Second):
			t.Fatal("no ServerHello via the test relay")
		}
		if early {
			if len(packet) <= 72 {
				t.Fatalf("early OPEN was absent from the first flight: %d bytes", len(packet))
			}
			expectTarget()
		} else {
			if len(packet) != 72 {
				t.Fatalf("challenge first flight included unexpected data: %d bytes", len(packet))
			}
			noTarget()
		}
		unblock()
		echo := make([]byte, len("test payload"))
		if _, err := io.ReadFull(app, echo); err != nil || string(echo) != "test payload" {
			t.Fatalf("target echo failed: %q %v", echo, err)
		}
		if !early {
			expectTarget()
		}
		if callsAfter := authorityCalls.Load(); callsAfter != callsBefore {
			t.Fatalf("cold link (early=%t) performed %d online Controller calls during handshake", early, callsAfter-callsBefore)
		}
		return packet
	}
	_ = run(false)
	captured := run(true)
	replay := func(expectHello bool) {
		t.Helper()
		c, err := net.DialTimeout("tcp", receiverAddress, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(captured); err != nil {
			t.Fatal(err)
		}
		first := make([]byte, 64)
		_, err = io.ReadFull(c, first)
		if expectHello && err != nil {
			t.Fatalf("receiver did not send authenticated reject: %v", err)
		}
		if n, err := c.Read(first); err != io.EOF || n != 0 {
			t.Fatalf("rejected flight continued to link settings: %d bytes, %v", n, err)
		}
		noTarget()
	}
	replay(true)
	// Roll back DB to older generation; wait briefly for receiver long-poll rollback fence to revoke lease.
	_ = putOProtoTestLink(t, s, link)
	raw, _ := json.Marshal(initial)
	if err := s.store.SetSetting(ctx, oprotoStoredLinks, string(raw)); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-polls:
			if ev.op == "sync" && ev.code == http.StatusForbidden {
				goto revoked
			}
		case <-deadline:
			t.Fatal("receiver did not observe DB rollback fence")
		}
	}
revoked:
	replay(true)
}

func TestOProtoDynamicMultiHopAndShapingProcesses(t *testing.T) {
	kernel := os.Getenv("OBOARD_TEST_OPROTO_KERNEL")
	if kernel == "" {
		t.Skip("set OBOARD_TEST_OPROTO_KERNEL to the built oboard-sb binary")
	}
	s, first, _ := newOProtoTest(t)
	ctx := t.Context()
	third := &model.Server{Name: "OProto dynamic egress", ListenIP: "127.0.0.1",
		PortRangeStart: 19000, PortRangeEnd: 19100, TrafficResetDay: 1}
	if err := s.store.CreateServer(ctx, third); err != nil {
		t.Fatal(err)
	}
	authority := httptest.NewTLSServer(s.Handler())
	defer authority.Close()
	if err := s.store.SetSetting(ctx, "controller_url", authority.URL); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate().Raw})

	// Three distinct target services: two allowed (TCP+UDP) and one explicitly denied.
	startEchoTarget := func(tag string) (string, int) {
		tcpLn := oprotoTestListen(t, "127.0.0.1:0")
		udpSock, err := net.ListenPacket("udp", tcpLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udpSock.Close() })
		go func() {
			for {
				c, err := tcpLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					b := make([]byte, 256)
					n, err := c.Read(b)
					if err != nil {
						return
					}
					_, _ = c.Write(append([]byte(tag+":"), b[:n]...))
				}()
			}
		}()
		go func() {
			b := make([]byte, 2048)
			for {
				n, addr, err := udpSock.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = udpSock.WriteTo(append([]byte(tag+":"), b[:n]...), addr)
			}
		}()
		return tcpLn.Addr().String(), tcpLn.Addr().(*net.TCPAddr).Port
	}
	targetA, portA := startEchoTarget("A")
	targetB, portB := startEchoTarget("B")
	blockedTarget, portBlocked := startEchoTarget("BLOCKED")

	reservePort := func() int {
		ln := oprotoTestListen(t, "127.0.0.1:0")
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	socksPort := reservePort()
	hop1Port := reservePort()
	hop2Port := reservePort()

	shaping := &oprotoShaping{
		PaddingMode:        "random",
		MaxPadBytes:        128,
		MaxOverheadPercent: 15,
		PacingMaxDelayMs:   2,
	}
	hop1 := oprotoLink{
		Name:           "dyn-one",
		SenderID:       first.SenderID,
		ReceiverID:     first.ReceiverID,
		SourceInbounds: []string{"socks-entry"},
		Receiver:       fmt.Sprintf("127.0.0.1:%d", hop1Port),
		ReceiveListen:  "127.0.0.1",
		Targets:        []string{"*:*"},
		AllowPrivate:   true,
		NextLink:       "dyn-two",
		UDP:            "native",
		Shaping:        shaping,
	}
	hop2 := oprotoLink{
		Name:          "dyn-two",
		SenderID:      first.ReceiverID,
		ReceiverID:    third.ID,
		Receiver:      fmt.Sprintf("127.0.0.1:%d", hop2Port),
		ReceiveListen: "127.0.0.1",
		Targets:       []string{"*:*"},
		DenyTargets:   []string{blockedTarget},
		AllowPrivate:  true,
		UDP:           "native",
		Shaping:       shaping,
	}
	_ = putOProtoTestLink(t, s, hop1, hop2)

	entryBase := fmt.Sprintf(`{"log":{"level":"error"},"inbounds":[{"type":"socks","tag":"socks-entry","listen":"127.0.0.1","listen_port":%d,"users":[{"username":"u","password":"p"}]}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"dns":{"servers":[{"type":"local","tag":"resolver"}],"final":"resolver"}}`, socksPort)
	relayBase := `{"log":{"level":"error"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"dns":{"servers":[{"type":"local","tag":"resolver"}],"final":"resolver"}}`

	cfgEgress, err := s.managedOProtoConfig(ctx, third.ID, relayBase)
	if err != nil {
		t.Fatal(err)
	}
	cfgRelay, err := s.managedOProtoConfig(ctx, first.ReceiverID, relayBase)
	if err != nil {
		t.Fatal(err)
	}
	cfgEntry, err := s.managedOProtoConfig(ctx, first.SenderID, entryBase)
	if err != nil {
		t.Fatal(err)
	}

	oprotoTestKernel(t, kernel, oprotoTestInjectCA(t, cfgEgress, ca, true), fmt.Sprintf("127.0.0.1:%d", hop2Port))
	oprotoTestKernel(t, kernel, oprotoTestInjectCA(t, cfgRelay, ca, true), fmt.Sprintf("127.0.0.1:%d", hop1Port))
	oprotoTestKernel(t, kernel, oprotoTestInjectCA(t, cfgEntry, ca, true), fmt.Sprintf("127.0.0.1:%d", socksPort))

	socksDialTCP := func(dstPort int) (net.Conn, error) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 2*time.Second)
		if err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		// Greeting: version 5, 1 method = username/password (0x02)
		if _, err := c.Write([]byte{5, 1, 2}); err != nil {
			_ = c.Close()
			return nil, err
		}
		var resp [2]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil || resp[0] != 5 || resp[1] != 2 {
			_ = c.Close()
			return nil, fmt.Errorf("socks method fail: %v %v", resp, err)
		}
		// User/pass auth: "u" / "p"
		if _, err := c.Write([]byte{1, 1, 'u', 1, 'p'}); err != nil {
			_ = c.Close()
			return nil, err
		}
		if _, err := io.ReadFull(c, resp[:]); err != nil || resp[1] != 0 {
			_ = c.Close()
			return nil, fmt.Errorf("socks auth fail: %v %v", resp, err)
		}
		// CONNECT 127.0.0.1:dstPort
		req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(dstPort >> 8), byte(dstPort)}
		if _, err := c.Write(req); err != nil {
			_ = c.Close()
			return nil, err
		}
		var reply [10]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		if reply[1] != 0 {
			_ = c.Close()
			return nil, fmt.Errorf("socks connect rejected: code=%d", reply[1])
		}
		return c, nil
	}

	// Dynamic TCP to Target A and Target B across 2 shaped OProto hops.
	for _, tc := range []struct {
		port int
		want string
	}{
		{portA, "A:hello"},
		{portB, "B:hello"},
	} {
		c, err := socksDialTCP(tc.port)
		if err != nil {
			t.Fatalf("dynamic TCP to %d failed: %v", tc.port, err)
		}
		_, _ = io.WriteString(c, "hello")
		got := make([]byte, len(tc.want))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != tc.want {
			_ = c.Close()
			t.Fatalf("dynamic TCP echo port=%d got=%q err=%v want=%q", tc.port, got, err, tc.want)
		}
		_ = c.Close()
	}

	// Blocked target must be rejected by deny_targets on hop2!
	if c, err := socksDialTCP(portBlocked); err == nil {
		_, _ = io.WriteString(c, "probe")
		buf := make([]byte, 16)
		n, rerr := c.Read(buf)
		_ = c.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("blocked target %s succeeded with %q", blockedTarget, buf[:n])
		}
	}

	// SOCKS5 UDP Associate forwarding to BOTH Target A and Target B on one association (multi-target UDP)!
	ctrl, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = ctrl.Write([]byte{5, 1, 2})
	var tmp [2]byte
	_, _ = io.ReadFull(ctrl, tmp[:])
	_, _ = ctrl.Write([]byte{1, 1, 'u', 1, 'p'})
	_, _ = io.ReadFull(ctrl, tmp[:])
	// UDP ASSOCIATE 0.0.0.0:0
	_, _ = ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var udpRep [10]byte
	if _, err := io.ReadFull(ctrl, udpRep[:]); err != nil || udpRep[1] != 0 {
		t.Fatalf("socks udp associate failed: %v %v", udpRep, err)
	}
	relayPort := int(binary.BigEndian.Uint16(udpRep[8:10]))
	udpConn, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", relayPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))

	for _, tc := range []struct {
		target string
		port   int
		want   string
	}{
		{targetA, portA, "A:udp-ok"},
		{targetB, portB, "B:udp-ok"},
	} {
		pkt := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(tc.port >> 8), byte(tc.port)}
		pkt = append(pkt, []byte("udp-ok")...)
		if _, err := udpConn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 256)
		n, err := udpConn.Read(reply)
		if err != nil || n < 10 || string(reply[10:n]) != tc.want {
			t.Fatalf("dynamic multi-target UDP %s failed: n=%d got=%q err=%v", tc.target, n, string(reply[min(10, n):n]), err)
		}
	}
}

func TestOProtoMixedUDPChainAndQuicModeProcesses(t *testing.T) {
	kernel := os.Getenv("OBOARD_TEST_OPROTO_KERNEL")
	if kernel == "" {
		t.Skip("set OBOARD_TEST_OPROTO_KERNEL to a built oboard-sb binary with_utls,with_gvisor")
	}
	ctx := t.Context()
	s, first, _ := newOProtoTest(t)
	exitNode := &model.Server{Name: "OProto mixed exit", ListenIP: "127.0.0.1",
		PortRangeStart: 19200, PortRangeEnd: 19300, TrafficResetDay: 1}
	if err := s.store.CreateServer(ctx, exitNode); err != nil {
		t.Fatal(err)
	}
	authority := httptest.NewTLSServer(s.Handler())
	defer authority.Close()
	if err := s.store.SetSetting(ctx, "controller_url", authority.URL); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate().Raw})

	udpTarget, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := udpTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteTo(buf[:n], peer)
		}
	}()
	tcpTarget := oprotoTestListen(t, "127.0.0.1:0")
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	reserve := func() int {
		ln := oprotoTestListen(t, "127.0.0.1:0")
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}
	entryPort := reserve()
	hop1Port := reserve()
	hop2Port := reserve()

	// Mixed chain: Hop 1 runs Native UDP (auto), Hop 2 runs UoT-only (native_udp=false) with quic_mode=reject_on_uot.
	hop1 := oprotoLink{
		Name:          "mix-hop1",
		SenderID:      first.SenderID,
		ReceiverID:    first.ReceiverID,
		SourcePort:    uint16(entryPort),
		Receiver:      fmt.Sprintf("127.0.0.1:%d", hop1Port),
		ReceiveListen: "127.0.0.1",
		Target:        udpTarget.LocalAddr().String(),
		NextLink:      "mix-hop2",
		UDP:           "auto",
	}
	hop2 := oprotoLink{
		Name:          "mix-hop2",
		SenderID:      first.ReceiverID,
		ReceiverID:    exitNode.ID,
		Receiver:      fmt.Sprintf("127.0.0.1:%d", hop2Port),
		ReceiveListen: "127.0.0.1",
		Target:        udpTarget.LocalAddr().String(),
		UDP:           "uot",
		QuicMode:      "reject_on_uot",
	}
	_ = putOProtoTestLink(t, s, hop1, hop2)

	for _, nodeID := range []int64{exitNode.ID, first.ReceiverID, first.SenderID} {
		raw, err := s.managedOProtoConfig(ctx, nodeID, oprotoPerfBase)
		if err != nil {
			t.Fatalf("node %d config: %v", nodeID, err)
		}
		_ = oprotoTestKernel(t, kernel, oprotoTestInjectCA(t, raw, ca, false), fmt.Sprintf("127.0.0.1:%d", hop1Port))
	}

	// Send a 1200-byte RFC 9000 QUIC Initial-sized UDP packet through Native UDP (Hop 1) -> UoT (Hop 2) -> UDP target!
	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", entryPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	payload := bytes.Repeat([]byte{0x6d}, 1200)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2048)
	n, err := conn.Read(got)
	if err != nil || !bytes.Equal(got[:n], payload) {
		t.Fatalf("mixed Native-UDP -> UoT 1200B echo failed: n=%d err=%v", n, err)
	}
	// Oversized 2048-byte UDP packet also succeeds seamlessly across auto (Hop 1) -> UoT (Hop 2)!
	big := bytes.Repeat([]byte{0x7a}, 2048)
	if _, err := conn.Write(big); err != nil {
		t.Fatal(err)
	}
	gotBig := make([]byte, 4096)
	n, err = conn.Read(gotBig)
	if err != nil || !bytes.Equal(gotBig[:n], big) {
		t.Fatalf("mixed auto -> UoT 2048B oversize echo failed: n=%d err=%v", n, err)
	}
	_ = tcpTarget
}

func oprotoTestListen(t *testing.T, address string) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func oprotoTestKernel(t *testing.T, kernel, config, address string) func() {
	t.Helper()
	_, stop := startOProtoTestKernel(t, kernel, config, address)
	return stop
}

func startOProtoTestKernel(t *testing.T, kernel, config, address string) (int, func()) {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("OBOARD_TEST_OPROTO_TMP"), "op-k-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	configPath := filepath.Join(dir, "kernel.json")
	socket := filepath.Join(dir, "k.sock")
	if len(socket) >= 104 {
		t.Fatal("set OBOARD_TEST_OPROTO_TMP to a short task-owned directory")
	}
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var once sync.Once
	cmd := exec.CommandContext(ctx, kernel, "-config", configPath, "-api", "unix:"+socket)
	cmd.Dir = dir
	log, err := os.Create(filepath.Join(dir, "kernel.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		cancel()
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- cmd.Wait() }()
	stop := func() { once.Do(func() { cancel(); <-stopped; _ = log.Close() }) }
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			file, err := os.Open(log.Name())
			if err == nil {
				defer file.Close()
				scanner := bufio.NewScanner(file)
				for scanner.Scan() {
					t.Log(scanner.Text())
				}
			}
		}
	})
	client := &http.Client{Timeout: 150 * time.Millisecond, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	defer client.CloseIdleConnections()
	for limit := time.Now().Add(5 * time.Second); time.Now().Before(limit); time.Sleep(15 * time.Millisecond) {
		response, err := client.Get("http://unix/runtime/status")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return cmd.Process.Pid, stop
			}
		}
	}
	t.Fatalf("kernel listener %s failed to start", address)
	return 0, nil
}

func TestOProtoControllerSignedDelivery(t *testing.T) {
	kernel, helper := os.Getenv("OBOARD_TEST_OPROTO_KERNEL"), os.Getenv("OBOARD_TEST_OPROTO_AGENT")
	if kernel == "" || helper == "" {
		t.Skip("set OBOARD_TEST_OPROTO_KERNEL and OBOARD_TEST_OPROTO_AGENT to the kernel and Agent test binary")
	}
	ctx := t.Context()
	s, link, fence := newOProtoTest(t)
	third := &model.Server{Name: "OProto final node", ListenIP: "127.0.0.1",
		PortRangeStart: 19000, PortRangeEnd: 19100, TrafficResetDay: 1}
	if err := s.store.CreateServer(ctx, third); err != nil {
		t.Fatal(err)
	}
	authority := httptest.NewTLSServer(s.Handler())
	defer authority.Close()
	if err := s.store.SetSetting(ctx, "controller_url", authority.URL); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate().Raw})
	s.ConfigureStealthTransport(fence)
	if err := s.StartStealthTransport(ctx); err != nil {
		t.Fatal(err)
	}
	reservation := oprotoTestListen(t, "127.0.0.1:0")
	agentAddress := reservation.Addr().String()
	_ = reservation.Close()
	if err := s.updateStealthConfig(ctx, stealthTransportConfig{Enabled: true, ListenAddress: agentAddress, PublicAddress: agentAddress}, true); err != nil {
		t.Fatal(err)
	}
	transport := s.stealthTransport.Load()
	temporary := os.Getenv("OBOARD_TEST_OPROTO_TMP")
	if temporary == "" {
		temporary = os.TempDir()
	}
	for _, id := range []int64{link.SenderID, link.ReceiverID, third.ID} {
		agentID := fmt.Sprintf("oproto-agent-%d", id)
		token, err := security.RandomToken(32)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.store.SetServerEnrollmentHash(ctx, id, security.HashSecret(token), time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.store.ClaimServerEnrollment(ctx, security.HashSecret(token), agentID, security.HashSecret(token)); err != nil {
			t.Fatal(err)
		}
		dir, err := os.MkdirTemp(temporary, "op-ag-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		if len(filepath.Join(dir, "k.sock")) >= 104 {
			t.Fatal("set OBOARD_TEST_OPROTO_TMP to a short task-owned directory")
		}
		output, err := os.Create(filepath.Join(dir, "agent.log"))
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(helper, "-test.run=^TestManagedOProtoAgentProcess$", "-test.v")
		command.Dir = dir
		command.Env = append(os.Environ(), "OBOARD_DISABLE_PUBLIC_IP_DETECT=1", "OBOARD_TEST_OPROTO_AGENT_PROCESS=1",
			"OBOARD_TEST_OPROTO_STATE="+dir, "OBOARD_TEST_OPROTO_KERNEL="+kernel,
			"OBOARD_TEST_OPROTO_NODE="+fmt.Sprint(id), "OBOARD_TEST_OPROTO_TOKEN="+token,
			"OBOARD_TEST_OPROTO_CONTROLLER="+agentAddress, "OBOARD_TEST_OPROTO_PIN="+transport.pin)
		command.Stdout, command.Stderr = output, output
		if err := command.Start(); err != nil {
			_ = output.Close()
			t.Fatal(err)
		}
		stopped := make(chan struct{})
		go func() { _ = command.Wait(); close(stopped) }()
		t.Cleanup(func() {
			_ = command.Process.Signal(os.Interrupt)
			select {
			case <-stopped:
			case <-time.After(3 * time.Second):
				_ = command.Process.Kill()
				<-stopped
			}
			_ = output.Close()
			if t.Failed() {
				raw, _ := os.ReadFile(output.Name())
				t.Log(string(raw))
			}
		})
	}
	target := oprotoTestListen(t, "127.0.0.1:0")
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	udpTarget, err := net.ListenPacket("udp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		var packet [2048]byte
		for {
			n, peer, err := udpTarget.ReadFrom(packet[:])
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteTo(packet[:n], peer)
		}
	}()
	source := oprotoTestListen(t, "127.0.0.1:0")
	link.SourcePort = uint16(source.Addr().(*net.TCPAddr).Port)
	sourceAddr := source.Addr().String()
	_ = source.Close()
	receiver := oprotoTestListen(t, "127.0.0.1:0")
	link.Receiver = receiver.Addr().String()
	_ = receiver.Close()
	link.ReceiveListen = "127.0.0.1"
	nextSource := oprotoTestListen(t, "127.0.0.1:0")
	link.Target = nextSource.Addr().String()
	next := oprotoLink{Name: "second-hop", SenderID: link.ReceiverID, ReceiverID: third.ID,
		SourcePort: uint16(nextSource.Addr().(*net.TCPAddr).Port), ReceiveListen: "127.0.0.1", Target: target.Addr().String()}
	finalReceiver := oprotoTestListen(t, "127.0.0.1:0")
	next.Receiver = finalReceiver.Addr().String()
	_ = nextSource.Close()
	_ = finalReceiver.Close()
	_ = putOProtoTestLink(t, s, link, next)
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	version, err := s.store.NextConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{third.ID, link.ReceiverID, link.SenderID} {
		var node *model.Server
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			node, err = s.store.GetServer(ctx, id)
			if err == nil && node.Status == model.ServerOnline {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if node == nil || node.Status != model.ServerOnline {
			t.Fatal("AgentLink peer did not become online")
		}
		config, err := s.generateServerCoreConfigInner(ctx, *node, data, core.NewProxyPathPortLedger(nil), true)
		if err != nil {
			t.Fatal(err)
		}
		raw := oprotoTestInjectCA(t, config.Config, ca, true)
		task, err := s.queueAgentTask(ctx, id, model.AgentTaskTypeApplyCoreConfig, model.ApplyCoreConfigTaskPayload{Config: raw}, version)
		if err != nil {
			t.Fatal(err)
		}
		deadline = time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			result, err := s.store.GetTask(ctx, task.ID)
			if err == nil && result.Status == "succeeded" {
				break
			}
			if err == nil && result.Status == "failed" {
				t.Fatalf("Agent rejected signed deployment: %s", result.ResultJSON)
			}
			time.Sleep(25 * time.Millisecond)
		}
		result, err := s.store.GetTask(ctx, task.ID)
		if err != nil || result.Status != "succeeded" {
			t.Fatalf("Agent did not ACK configuration: %v", err)
		}
	}
	conn, err := net.DialTimeout("tcp", sourceAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "signed deployment"); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("signed deployment"))
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "signed deployment" {
		t.Fatalf("signed configuration did not forward: %q %v", echo, err)
	}
	udp, err := net.DialTimeout("udp", sourceAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(8 * time.Second))
	payload := bytes.Repeat([]byte("oproto"), 192)
	if _, err := udp.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload)+1)
	n, err := udp.Read(reply)
	if err != nil || !bytes.Equal(reply[:n], payload) {
		t.Fatalf("two-hop native UDP did not forward: received %d bytes, %v", n, err)
	}
}

func oprotoTestInjectCA(t *testing.T, raw string, ca []byte, nativeRequired bool) string {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"inbounds", "outbounds"} {
		for _, v := range config[k].([]any) {
			if managed, ok := v.(map[string]any)["managed"].(map[string]any); ok {
				managed["ca_pem"] = string(ca)
				if nativeRequired && k == "outbounds" {
					v.(map[string]any)["udp"] = "native"
				}
			}
		}
	}
	output, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return string(output)
}

func TestProxyPathGeneratedOProtoChainRealKernel(t *testing.T) {
	kernel := os.Getenv("OBOARD_TEST_OPROTO_KERNEL")
	if kernel == "" {
		t.Skip("set OBOARD_TEST_OPROTO_KERNEL to the built oboard-sb binary")
	}

	// Start real TCP and UDP echo targets on loopback.
	tcpTarget := oprotoTestListen(t, "127.0.0.1:0")
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	udpTarget, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpTarget.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteTo(buf[:n], addr)
		}
	}()

	freePort := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		return p
	}
	entryPort := freePort()
	bPort := freePort()
	cPort := freePort()

	serverA := model.Server{ID: 1, Name: "EdgeA", ChainSecret: "secret-a", PublicIPv4: "127.0.0.1", ListenIP: "127.0.0.1", IPStack: model.IPStackIPv4Only, PortRangeStart: 40000, PortRangeEnd: 40100}
	serverB := model.Server{ID: 2, Name: "RelayB", ChainSecret: "secret-b", PublicIPv4: "127.0.0.1", ListenIP: "127.0.0.1", IPStack: model.IPStackIPv4Only, PortRangeStart: bPort, PortRangeEnd: bPort}
	serverC := model.Server{ID: 3, Name: "ExitC", ChainSecret: "secret-c", PublicIPv4: "127.0.0.1", ListenIP: "127.0.0.1", IPStack: model.IPStackIPv4Only, PortRangeStart: cPort, PortRangeEnd: cPort}
	entry := model.Inbound{ID: 10, ServerID: serverA.ID, Name: "socks-entry", Protocol: model.ProtocolSocks, ListenIP: "127.0.0.1", Port: entryPort, ConfigJSON: `{}`, Enabled: true}
	user := model.User{
		ID:            1,
		Username:      "alice",
		ProxyUsername: "alice",
		ProxyPassword: "alice-password",
		ProxyUUID:     "11111111-1111-4111-8111-111111111111",
		Status:        "active",
		ProxyCredentials: []model.ProxyCredential{
			{ID: "cred-101", UserID: 1, InboundID: entry.ID, PathID: 101, Protocol: model.ProtocolSocks, Status: "active", Username: "alice__oboard_path_101", Password: "alice-password-101", UUID: "11111111-1111-4111-8111-111111111101"},
			{ID: "cred-102", UserID: 1, InboundID: entry.ID, PathID: 102, Protocol: model.ProtocolSocks, Status: "active", Username: "alice__oboard_path_102", Password: "alice-password-102", UUID: "11111111-1111-4111-8111-111111111102"},
		},
	}

	bID, cID := serverB.ID, serverC.ID
	paths := []model.ProxyPath{
		{ID: 101, Name: "A-B-direct", InboundID: entry.ID, Secret: "path-101-secret", Enabled: true},
		{ID: 102, Name: "A-B-C-direct", InboundID: entry.ID, Secret: "path-102-secret", Enabled: true},
	}
	steps := []model.ProxyPathStep{
		// Path 101: A -> B (OProto auto) -> direct
		{ID: 1001, PathID: 101, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &bID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`},
		// Path 102: A -> B (shared OProto listener, UoT mode) -> C (OProto auto) -> direct
		{ID: 1002, PathID: 102, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &bID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto","oproto_udp":"uot"}`},
		{ID: 1003, PathID: 102, Position: 2, NodeType: model.ProxyPathStepServerInbound, ServerID: &cID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`},
	}
	opts := core.ConfigOptions{
		Servers:        []model.Server{serverA, serverB, serverC},
		Inbounds:       []model.Inbound{entry},
		ProxyPaths:     paths,
		ProxyPathSteps: steps,
		InboundUsers:   []model.InboundUser{{InboundID: entry.ID, UserID: user.ID, Enabled: true}},
		ProxyPathUsers: []model.ProxyPathUser{
			{ProxyPathID: 101, InboundID: entry.ID, UserID: user.ID, Enabled: true},
			{ProxyPathID: 102, InboundID: entry.ID, UserID: user.ID, Enabled: true},
		},
		DisableRuntimeUsers: true,
	}

	gen := func(srv model.Server) string {
		t.Helper()
		raw, err := core.GenerateServerConfigWithOptions(srv, opts.Inbounds, nil, nil, []model.User{user}, opts)
		if err != nil {
			t.Fatalf("GenerateServerConfigWithOptions(%s): %v", srv.Name, err)
		}
		var cfg core.SingBoxConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		if err := core.ValidateGeneratedSingBoxConfig(cfg); err != nil {
			t.Fatalf("ValidateGeneratedSingBoxConfig(%s): %v", srv.Name, err)
		}
		cfg.OBoard = nil
		out, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	cfgC := gen(serverC)
	cfgB := gen(serverB)
	cfgA := gen(serverA)

	stopC := oprotoTestKernel(t, kernel, cfgC, fmt.Sprintf("127.0.0.1:%d", cPort))
	defer stopC()
	stopB := oprotoTestKernel(t, kernel, cfgB, fmt.Sprintf("127.0.0.1:%d", bPort))
	defer stopB()
	stopA := oprotoTestKernel(t, kernel, cfgA, fmt.Sprintf("127.0.0.1:%d", entryPort))
	defer stopA()

	// Find branch usernames emitted on Server A's SOCKS5 inbound so we can dial both paths!
	var parsedA struct {
		Inbounds []struct {
			Tag   string `json:"tag"`
			Users []struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"users"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(cfgA), &parsedA); err != nil {
		t.Fatal(err)
	}
	if len(parsedA.Inbounds) != 1 || len(parsedA.Inbounds[0].Users) != 2 {
		t.Fatalf("expected 2 branch SOCKS5 users on Server A, got %+v", parsedA.Inbounds)
	}

	socks5TCP := func(username, password, payload string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		// Method negotiation: username/password (0x02)
		if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, 2)
		if _, err := io.ReadFull(c, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x02 {
			t.Fatalf("socks5 method reply = %x %v", resp, err)
		}
		auth := append([]byte{0x01, byte(len(username))}, []byte(username)...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, []byte(password)...)
		if _, err := c.Write(auth); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x00 {
			t.Fatalf("socks5 auth reply = %x %v", resp, err)
		}
		addr := tcpTarget.Addr().(*net.TCPAddr)
		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(addr.Port >> 8), byte(addr.Port)}
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		connectResp := make([]byte, 10)
		if _, err := io.ReadFull(c, connectResp); err != nil || connectResp[1] != 0x00 {
			t.Fatalf("socks5 connect reply = %x %v", connectResp, err)
		}
		if _, err := io.WriteString(c, payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != payload {
			t.Fatalf("socks5 TCP echo for %s = %q (%v), want %q", username, got, err, payload)
		}
	}

	socks5UDP := func(username, password, payload string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, 2)
		if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x02 {
			t.Fatalf("socks5 udp method reply = %x %v", resp, err)
		}
		auth := append([]byte{0x01, byte(len(username))}, []byte(username)...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, []byte(password)...)
		if _, err := c.Write(auth); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x00 {
			t.Fatalf("socks5 udp auth reply = %x %v", resp, err)
		}
		// UDP ASSOCIATE (0x03)
		if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		assocResp := make([]byte, 10)
		if _, err := io.ReadFull(c, assocResp); err != nil || assocResp[1] != 0x00 {
			t.Fatalf("socks5 udp associate reply = %x %v", assocResp, err)
		}
		relayPort := int(binary.BigEndian.Uint16(assocResp[8:10]))
		udpConn, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", relayPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer udpConn.Close()
		_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
		dst := udpTarget.LocalAddr().(*net.UDPAddr)
		pkt := []byte{0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(dst.Port >> 8), byte(dst.Port)}
		pkt = append(pkt, []byte(payload)...)
		if _, err := udpConn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, err := udpConn.Read(buf)
		if err != nil || n <= 10 || string(buf[10:n]) != payload {
			t.Fatalf("socks5 UDP echo for %s = %q (%v), want %q", username, string(buf[min(10, n):n]), err, payload)
		}
	}

	for _, u := range parsedA.Inbounds[0].Users {
		socks5TCP(u.Username, u.Password, "oproto-chain-tcp-"+u.Username)
		socks5UDP(u.Username, u.Password, "oproto-chain-udp-"+u.Username)
	}
}
