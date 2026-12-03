package controller

import (
	"bufio"
	"bytes"
	"context"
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
	epochPolls := make(chan bool, 32)
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		if rec.Code == http.StatusOK || rec.Code == http.StatusNoContent {
			select {
			case epochPolls <- rec.Code == http.StatusOK:
			default:
			}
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
		setOProtoTestCold(t, s, early)
		for len(epochPolls) > 0 {
			<-epochPolls
		}
		stop := oprotoTestKernel(t, kernel, senderConfig, sourceAddress)
		defer stop()
		for {
			select {
			case enabled := <-epochPolls:
				if enabled == early {
					goto ready
				}
			case <-time.After(4 * time.Second):
				t.Fatal("sender did not receive the cold setting")
			}
		}
	ready:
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
	_ = putOProtoTestLink(t, s, link)
	raw, _ := json.Marshal(initial)
	if err := s.store.SetSetting(ctx, oprotoStoredLinks, string(raw)); err != nil {
		t.Fatal(err)
	}
	replay(true)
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
