package controller

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const oprotoPerfBase = `{"log":{"level":"error"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"dns":{"servers":[{"type":"local","tag":"resolver"}],"final":"resolver"}}`

type oprotoPerfRelay struct {
	net.Listener
	remote      string
	delay       time.Duration
	mu          sync.Mutex
	connections map[net.Conn]net.Conn
}

func (r *oprotoPerfRelay) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for inbound, outbound := range r.connections {
		_ = inbound.Close()
		_ = outbound.Close()
	}
}

func (r *oprotoPerfRelay) serve() {
	for {
		in, err := r.Accept()
		if err != nil {
			return
		}
		out, err := net.DialTimeout("tcp", r.remote, time.Second)
		if err != nil {
			_ = in.Close()
			continue
		}
		r.mu.Lock()
		r.connections[in] = out
		r.mu.Unlock()
		go func() {
			defer func() {
				_ = in.Close()
				_ = out.Close()
				r.mu.Lock()
				delete(r.connections, in)
				r.mu.Unlock()
			}()
			done := make(chan struct{})
			go func() { defer close(done); r.forward(out, in) }()
			r.forward(in, out)
			<-done
		}()
	}
}

func (r *oprotoPerfRelay) forward(dst, src net.Conn) {
	defer dst.(*net.TCPConn).CloseWrite()
	if r.delay == 0 {
		_, _ = io.Copy(dst, src)
		return
	}
	type segment struct {
		payload []byte
		due     time.Time
	}
	queue := make(chan segment, 256)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(queue)
		buffer := make([]byte, 65536)
		for {
			n, err := src.Read(buffer)
			if n > 0 {
				select {
				case queue <- segment{bytes.Clone(buffer[:n]), time.Now().Add(r.delay)}:
				case <-done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for s := range queue {
		if delay := time.Until(s.due); delay > 0 {
			time.Sleep(delay)
		}
		if _, err := dst.Write(s.payload); err != nil {
			return
		}
	}
}

type oprotoPerfRig struct {
	t                      *testing.T
	server                 *Server
	nodeIDs                [3]int64
	kernel, target         string
	ca                     []byte
	checkDelay                   atomic.Int64
	syncs, epochs, onlineChecks  atomic.Uint64
	rxReady, txReady             atomic.Uint64
	arrivals                     chan time.Time
	received               atomic.Uint64
	checksMu               sync.Mutex
	checks                 []time.Duration
}

func newOProtoPerfRig(t *testing.T) *oprotoPerfRig {
	t.Helper()
	kernel := os.Getenv("OBOARD_TEST_OPROTO_KERNEL")
	if kernel == "" {
		t.Skip("requires a compiled oboard-sb")
	}
	s, first, _ := newOProtoTest(t)
	last := &model.Server{Name: "OProto performance egress", ListenIP: "127.0.0.1", PortRangeStart: 19000, PortRangeEnd: 19100, TrafficResetDay: 1}
	if err := s.store.CreateServer(t.Context(), last); err != nil {
		t.Fatal(err)
	}
	tcp := oprotoTestListen(t, "127.0.0.1:0")
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	r := &oprotoPerfRig{t: t, server: s, nodeIDs: [3]int64{first.SenderID, first.ReceiverID, last.ID}, kernel: kernel, target: tcp.Addr().String(), arrivals: make(chan time.Time, 16384)}
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			select {
			case r.arrivals <- time.Now():
			default:
			}
			go func() {
				defer c.Close()
				var b [1]byte
				if _, err := io.ReadFull(c, b[:]); err != nil {
					return
				}
				switch b[0] {
				case 'D':
					payload := make([]byte, 65536)
					for {
						if _, err := c.Write(payload); err != nil {
							return
						}
					}
				case 'C':
					_, _ = c.Write(b[:])
				case 'E':
					_, _ = c.Write(b[:])
					_, _ = io.Copy(io.Discard, c)
				}
			}()
		}
	}()
	go func() {
		var b [1600]byte
		for {
			n, peer, err := udp.ReadFrom(b[:])
			if err != nil {
				return
			}
			if n != 0 && b[0] == 'E' {
				_, _ = udp.WriteTo(b[:n], peer)
			}
			if n != 0 && b[0] == 'D' {
				r.received.Add(1)
			}
		}
	}()
	authority := httptest.NewTLSServer(http.HandlerFunc(r.serveAuthority))
	t.Cleanup(authority.Close)
	r.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate().Raw})
	if err := s.store.SetSetting(t.Context(), "controller_url", authority.URL); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *oprotoPerfRig) serveAuthority(w http.ResponseWriter, req *http.Request) {
	data, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(data))
	var command struct {
		Operation string `json:"operation"`
		KnownSeq  uint64 `json:"known_seq"`
	}
	_ = json.Unmarshal(data, &command)
	delay := time.Duration(r.checkDelay.Load()) / 2
	if delay != 0 {
		time.Sleep(delay)
	}
	rec := httptest.NewRecorder()
	start := time.Now()
	r.server.Handler().ServeHTTP(rec, req)
	elapsed := time.Since(start)
	if delay != 0 {
		time.Sleep(delay)
	}
	if rec.Code == http.StatusOK {
		var reply oprotoAuthorityReply
		_ = json.Unmarshal(rec.Body.Bytes(), &reply)
		switch command.Operation {
		case "sync":
			r.syncs.Add(1)
			if command.KnownSeq == 0 {
				r.rxReady.Add(1)
			}
		case "epoch":
			r.epochs.Add(1)
			if reply.LinkEpoch != "" || !reply.Cold0RTTEnabled {
				r.txReady.Add(1)
			}
		default:
			r.onlineChecks.Add(1)
			r.checksMu.Lock()
			r.checks = append(r.checks, elapsed)
			r.checksMu.Unlock()
		}
	}
	for name, values := range rec.Header() {
		w.Header()[name] = values
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

type oprotoPerfStack struct {
	entry  string
	ports  []int
	stops  []func()
	relays []*oprotoPerfRelay
}

func (b *oprotoPerfStack) close() {
	for _, stop := range b.stops {
		stop()
	}
	for _, relay := range b.relays {
		_ = relay.Close()
		relay.reset()
	}
}

func (r *oprotoPerfRig) start(ss, native, shaped bool, dataRTT time.Duration) *oprotoPerfStack {
	t := r.t
	t.Helper()
	ports := make([]int, 4)
	reservations := make([]net.Listener, len(ports))
	for i := range reservations {
		reservations[i] = oprotoTestListen(t, "127.0.0.1:0")
		ports[i] = reservations[i].Addr().(*net.TCPAddr).Port
	}
	addrs := make([]string, 4)
	for i, n := range ports {
		addrs[i] = fmt.Sprintf("127.0.0.1:%d", n)
	}
	actual := append([]string(nil), addrs...)
	listen := "127.0.0.1"
	b := &oprotoPerfStack{entry: addrs[0]}
	if shaped {
		listen = "::1"
		for _, i := range []int{1, 2} {
			actual[i] = fmt.Sprintf("[::1]:%d", ports[i])
			relay := &oprotoPerfRelay{Listener: reservations[i], remote: actual[i], delay: dataRTT / 2, connections: make(map[net.Conn]net.Conn)}
			reservations[i] = nil
			b.relays = append(b.relays, relay)
			go relay.serve()
		}
	}
	for _, socket := range reservations {
		if socket != nil {
			_ = socket.Close()
		}
	}
	t.Cleanup(b.close)
	if !ss {
		putOProtoTestLink(t, r.server,
			oprotoLink{Name: "first", SenderID: r.nodeIDs[0], ReceiverID: r.nodeIDs[1], SourcePort: uint16(ports[0]), Receiver: addrs[1], ReceiveListen: listen, Target: addrs[3]},
			oprotoLink{Name: "second", SenderID: r.nodeIDs[1], ReceiverID: r.nodeIDs[2], SourcePort: uint16(ports[3]), Receiver: addrs[2], ReceiveListen: listen, Target: r.target})
	}
	var passwords [2]string
	if ss {
		for i := range passwords {
			var key [16]byte
			if _, err := rand.Read(key[:]); err != nil {
				t.Fatal(err)
			}
			passwords[i] = base64.StdEncoding.EncodeToString(key[:])
		}
	}
	for i := 2; i >= 0; i-- {
		var raw string
		if ss {
			var config map[string]any
			if err := json.Unmarshal([]byte(oprotoPerfBase), &config); err != nil {
				t.Fatal(err)
			}
			in := map[string]any{"type": "oproto-entry", "tag": "ingress", "listen": "127.0.0.1", "listen_port": ports[i]}
			if i != 0 {
				in = map[string]any{"type": "shadowsocks", "tag": "ingress", "listen": listen, "listen_port": ports[i], "password": passwords[i-1], "method": "2022-blake3-aes-128-gcm"}
			}
			config["inbounds"] = []any{in}
			rule := map[string]any{"inbound": []string{"ingress"}, "action": "route", "outbound": "direct"}
			if i < 2 {
				out := map[string]any{"type": "shadowsocks", "tag": "secure", "server": "127.0.0.1", "server_port": ports[i+1], "password": passwords[i], "method": "2022-blake3-aes-128-gcm"}
				config["outbounds"] = append(config["outbounds"].([]any), out)
				host, port, _ := net.SplitHostPort(r.target)
				rule["outbound"], rule["override_address"] = "secure", host
				rule["override_port"], _ = strconv.Atoi(port)
			}
			config["route"].(map[string]any)["rules"] = []any{rule}
			value, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			raw = string(value)
		} else {
			value, err := r.server.managedOProtoConfig(t.Context(), r.nodeIDs[i], oprotoPerfBase)
			if err != nil {
				t.Fatal(err)
			}
			raw = oprotoTestInjectCA(t, value, r.ca, native)
		}
		pid, stop := startOProtoTestKernel(t, r.kernel, raw, actual[i])
		b.ports = append(b.ports, pid)
		b.stops = append(b.stops, stop)
	}
	return b
}

func oprotoPerfEcho(address, network string, kind byte) (time.Time, error) {
	c, err := net.DialTimeout(network, address, time.Second)
	if err != nil {
		return time.Time{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte{kind}
	if network == "udp" {
		payload = make([]byte, 1152)
		payload[0] = kind
	}
	if _, err = c.Write(payload); err != nil {
		return time.Time{}, err
	}
	if _, err = io.ReadFull(c, payload); err != nil {
		return time.Time{}, err
	}
	at := time.Now()
	if payload[0] != kind {
		return time.Time{}, fmt.Errorf("invalid echo")
	}
	if network == "tcp" && kind == 'E' {
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = io.Copy(io.Discard, c)
	}
	return at, nil
}

func (r *oprotoPerfRig) clearArrivals() {
	for {
		select {
		case <-r.arrivals:
		default:
			return
		}
	}
}

func (r *oprotoPerfRig) checkSamples() []time.Duration {
	r.checksMu.Lock()
	defer r.checksMu.Unlock()
	samples := r.checks
	r.checks = nil
	return samples
}

func oprotoPerfLatency(samples []time.Duration) string {
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	ms := func(p int) float64 { return float64(samples[(len(samples)*p+99)/100-1]) / float64(time.Millisecond) }
	return fmt.Sprintf("%.3f/%.3f ms", ms(50), ms(95))
}

func oprotoPerfCPU(t *testing.T, pids []int) float64 {
	t.Helper()
	args := []string{"-o", "time="}
	for _, pid := range pids {
		args = append(args, "-p", strconv.Itoa(pid))
	}
	raw, err := exec.Command("ps", args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	for _, value := range strings.Fields(string(raw)) {
		var seconds float64
		for _, part := range strings.Split(value, ":") {
			v, e := strconv.ParseFloat(part, 64)
			if e != nil {
				t.Fatal(e)
			}
			seconds = seconds*60 + v
		}
		sum += seconds
	}
	return sum
}

func TestOProtoTwoHopPerformance(t *testing.T) {
	if os.Getenv("OBOARD_TEST_OPROTO_PERF") == "" {
		t.Skip("opt-in two-hop performance regression")
	}
	previous := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(previous)
	r := newOProtoPerfRig(t)
	t.Run("TCP latency", func(t *testing.T) {
		r.t = t
		for _, mode := range []string{"ss", "off", "on"} {
			for _, rtt := range []int{0, 10} {
				setOProtoTestCold(t, r.server, mode == "on")
				rxBase, txBase := r.rxReady.Load(), r.txReady.Load()
				b := r.start(mode == "ss", false, true, time.Duration(rtt)*time.Millisecond)
				if mode != "ss" {
					deadline := time.Now().Add(6 * time.Second)
					for (r.rxReady.Load() < rxBase+2 || r.txReady.Load() < txBase+2) && time.Now().Before(deadline) {
						time.Sleep(10 * time.Millisecond)
					}
					if r.rxReady.Load() < rxBase+2 || r.txReady.Load() < txBase+2 {
						t.Fatal("missing receiver/sender lease sync")
					}
					time.Sleep(30 * time.Millisecond)
				}
				if _, err := oprotoPerfEcho(b.entry, "tcp", 'E'); err != nil {
					t.Fatal(err)
				}
				checks := []int{0}
				if mode != "ss" && rtt == 10 {
					checks = []int{0, 10, 30}
				}
				for _, control := range checks {
					r.checkDelay.Store(int64(time.Duration(control) * time.Millisecond))
					online := r.onlineChecks.Load()
					r.checkSamples()
					var samples, target []time.Duration
					for range 40 {
						for _, relay := range b.relays {
							relay.reset()
						}
						time.Sleep(75 * time.Millisecond)
						r.clearArrivals()
						start := time.Now()
						finish, err := oprotoPerfEcho(b.entry, "tcp", 'E')
						if err != nil {
							t.Fatalf("%s/%d/%d: %v", mode, rtt, control, err)
						}
						samples = append(samples, finish.Sub(start))
						target = append(target, (<-r.arrivals).Sub(start))
					}
					onlineDelta := r.onlineChecks.Load() - online
					if onlineDelta != 0 {
						t.Fatalf("policy %s performed %d online checks during cold links", mode, onlineDelta)
					}
					t.Logf("%s cold data RTT %d Controller RTT %d p50/p95 %s target %s (online checks=%d)", mode, rtt, control, oprotoPerfLatency(samples), oprotoPerfLatency(target), onlineDelta)
				}
				r.checkDelay.Store(0)
				before := r.onlineChecks.Load()
				var hot []time.Duration
				for range 100 {
					start := time.Now()
					finish, err := oprotoPerfEcho(b.entry, "tcp", 'E')
					if err != nil {
						t.Fatal(err)
					}
					hot = append(hot, finish.Sub(start))
				}
				if r.onlineChecks.Load() != before {
					t.Fatal("hot Mux triggered online authority checks")
				}
				t.Logf("%s warm data RTT %d p50/p95 %s", mode, rtt, oprotoPerfLatency(hot))
				b.close()
			}
		}
	})
	t.Run("cold UDP", func(t *testing.T) {
		r.t = t
		setOProtoTestCold(t, r.server, false)
		for _, ss := range []bool{true, false} {
			var samples []time.Duration
			for range 24 {
				b := r.start(ss, !ss, false, 0)
				start := time.Now()
				finish, err := oprotoPerfEcho(b.entry, "udp", 'E')
				if err != nil {
					t.Fatal(err)
				}
				samples = append(samples, finish.Sub(start))
				b.close()
			}
			t.Logf("ss=%t cold UDP p50/p95 %s", ss, oprotoPerfLatency(samples))
		}
	})
	t.Run("rapid close", func(t *testing.T) {
		r.t = t
		for _, ss := range []bool{true, false} {
			b := r.start(ss, !ss, false, 0)
			if _, err := oprotoPerfEcho(b.entry, "tcp", 'E'); err != nil {
				t.Fatal(err)
			}
			before := r.onlineChecks.Load()
			for range 4 {
				for j := 0; j < 1200; j++ {
					if _, err := oprotoPerfEcho(b.entry, "tcp", 'C'); err != nil {
						t.Fatalf("ss=%t rapid close sample %d: %v", ss, j, err)
					}
				}
			}
			if r.onlineChecks.Load() != before {
				t.Fatal("rapid short-flow closures rebuilt a hot link")
			}
			t.Logf("ss=%t rapid close 4800/4800 and zero reauth", ss)
			b.close()
		}
	})
	t.Run("throughput", func(t *testing.T) {
		r.t = t
		for _, ss := range []bool{true, false} {
			b := r.start(ss, !ss, false, 0)
			if _, err := oprotoPerfEcho(b.entry, "udp", 'E'); err != nil {
				t.Fatal(err)
			}
			var hotUDP []time.Duration
			for range 39 {
				start := time.Now()
				finish, err := oprotoPerfEcho(b.entry, "udp", 'E')
				if err != nil {
					t.Fatal(err)
				}
				hotUDP = append(hotUDP, finish.Sub(start))
			}
			t.Logf("ss=%t warm UDP new flow p50/p95 %s", ss, oprotoPerfLatency(hotUDP))
			for _, rate := range []int{5000, 20000, 50000} {
				for trial := 1; trial <= 3; trial++ {
					mbps, cpu, loss := r.bulkUDP(b, rate)
					t.Logf("ss=%t UDP pps=%d trial=%d %.2f Mb/s CPU %.1f%% loss %.2f%%", ss, rate, trial, mbps, cpu, loss)
				}
			}
			for _, streams := range []int{1, 8} {
				for trial := 1; trial <= 3; trial++ {
					mbps, cpu := oprotoPerfBulkTCP(t, b, streams)
					t.Logf("ss=%t TCP flows=%d trial=%d %.2f Mb/s CPU %.1f%%", ss, streams, trial, mbps, cpu)
				}
			}
			b.close()
		}
	})
	t.Run("uot", func(t *testing.T) {
		r.t = t
		b := r.startUoT()
		defer b.close()
		if _, err := oprotoPerfEcho(b.entry, "udp", 'E'); err != nil {
			t.Fatal(err)
		}
		var warmUoT []time.Duration
		for range 39 {
			start := time.Now()
			finish, err := oprotoPerfEcho(b.entry, "udp", 'E')
			if err != nil {
				t.Fatal(err)
			}
			warmUoT = append(warmUoT, finish.Sub(start))
		}
		t.Logf("uot warm UDP new flow p50/p95 %s", oprotoPerfLatency(warmUoT))
		for _, rate := range []int{5000, 20000, 50000} {
			for trial := 1; trial <= 3; trial++ {
				mbps, cpu, loss := r.bulkUDP(b, rate)
				t.Logf("uot UDP pps=%d trial=%d %.2f Mb/s CPU %.1f%% loss %.2f%%", rate, trial, mbps, cpu, loss)
			}
		}
		// Measure UoT echo latency while a concurrent bulk TCP download saturates the same two-hop stack.
		bulkConn, err := net.Dial("tcp", b.entry)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bulkConn.Write([]byte{'D'}); err != nil {
			_ = bulkConn.Close()
			t.Fatal(err)
		}
		if _, err := io.ReadFull(bulkConn, make([]byte, 131072)); err != nil {
			_ = bulkConn.Close()
			t.Fatal(err)
		}
		bulkDone := make(chan struct{})
		go func() {
			defer close(bulkDone)
			_, _ = io.Copy(io.Discard, bulkConn)
		}()
		var loadedUoT []time.Duration
		for range 40 {
			start := time.Now()
			finish, err := oprotoPerfEcho(b.entry, "udp", 'E')
			if err != nil {
				_ = bulkConn.Close()
				<-bulkDone
				t.Fatal(err)
			}
			loadedUoT = append(loadedUoT, finish.Sub(start))
		}
		_ = bulkConn.Close()
		<-bulkDone
		t.Logf("uot under bulk TCP load p50/p95 %s", oprotoPerfLatency(loadedUoT))
	})
}

func (r *oprotoPerfRig) startUoT() *oprotoPerfStack {
	t := r.t
	t.Helper()
	r.checkDelay.Store(0)
	var ports [3]int
	for i := range ports {
		ln := oprotoTestListen(t, "127.0.0.1:0")
		ports[i] = ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
	}
	b := &oprotoPerfStack{entry: fmt.Sprintf("127.0.0.1:%d", ports[0])}
	t.Cleanup(b.close)
	links := []oprotoLink{
		{Name: "uot-hop1", SenderID: r.nodeIDs[0], ReceiverID: r.nodeIDs[1], SourcePort: uint16(ports[0]),
			Receiver: fmt.Sprintf("127.0.0.1:%d", ports[1]), ReceiveListen: "127.0.0.1",
			Target: r.target, NextLink: "uot-hop2", UDP: "uot"},
		{Name: "uot-hop2", SenderID: r.nodeIDs[1], ReceiverID: r.nodeIDs[2],
			Receiver: fmt.Sprintf("127.0.0.1:%d", ports[2]), ReceiveListen: "127.0.0.1",
			Target: r.target, UDP: "uot"},
	}
	_ = putOProtoTestLink(t, r.server, links...)
	for i := 2; i >= 0; i-- {
		value, err := r.server.managedOProtoConfig(t.Context(), r.nodeIDs[i], oprotoPerfBase)
		if err != nil {
			t.Fatal(err)
		}
		raw := oprotoTestInjectCA(t, value, r.ca, false)
		pid, stop := startOProtoTestKernel(t, r.kernel, raw, fmt.Sprintf("127.0.0.1:%d", ports[i]))
		b.ports = append(b.ports, pid)
		b.stops = append(b.stops, stop)
	}
	return b
}

func oprotoPerfBulkTCP(t *testing.T, b *oprotoPerfStack, streams int) (float64, float64) {
	t.Helper()
	conns := make([]net.Conn, streams)
	for i := range conns {
		c, err := net.Dial("tcp", b.entry)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
		if _, err = c.Write([]byte{'D'}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 131072)); err != nil {
			t.Fatal(err)
		}
	}
	cpu := oprotoPerfCPU(t, b.ports)
	start := time.Now()
	type result struct {
		count int64
		err   error
	}
	results := make(chan result, streams)
	for _, c := range conns {
		_ = c.SetReadDeadline(start.Add(3 * time.Second))
		go func() { n, err := io.Copy(io.Discard, c); results <- result{n, err} }()
	}
	var bytes int64
	for range conns {
		result := <-results
		if e, ok := result.err.(net.Error); !ok || !e.Timeout() {
			t.Fatalf("TCP bulk ended early: %v", result.err)
		}
		bytes += result.count
	}
	elapsed := time.Since(start).Seconds()
	return float64(bytes) * 8 / (elapsed * 1e6), 100 * (oprotoPerfCPU(t, b.ports) - cpu) / elapsed
}

func (r *oprotoPerfRig) bulkUDP(b *oprotoPerfStack, rate int) (float64, float64, float64) {
	t := r.t
	t.Helper()
	c, err := net.Dial("udp", b.entry)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	packet := make([]byte, 1152)
	packet[0] = 'E'
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = c.Write(packet); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(c, packet); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Time{})
	packet[0] = 'D'
	cpu, received := oprotoPerfCPU(t, b.ports), r.received.Load()
	start := time.Now()
	for i := range 3000 {
		if delay := time.Until(start.Add(time.Duration(i) * time.Millisecond)); delay > 0 {
			time.Sleep(delay)
		}
		for range rate / 1000 {
			if _, err := c.Write(packet); err != nil {
				t.Fatal(err)
			}
		}
	}
	elapsed := time.Since(start).Seconds()
	time.Sleep(100 * time.Millisecond)
	n := r.received.Load() - received
	return float64(n) * float64(len(packet)*8) / (elapsed * 1e6), 100 * (oprotoPerfCPU(t, b.ports) - cpu) / elapsed, 100 * (1 - float64(n)/float64(rate*3))
}
