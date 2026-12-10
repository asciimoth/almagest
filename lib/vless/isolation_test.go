package vless_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	isolationDestination = "127.0.0.1:8080"
	isolationTimeout     = 5 * time.Second
)

type isolationReceiverClass struct {
	receiverClass
	created chan *networktest.Receiver
}

func (c isolationReceiverClass) NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error) {
	receiver := networktest.NewReceiver(16)
	c.created <- receiver
	return receiver, nil
}

type isolationPair struct {
	name, address        string
	credential           uuid.UUID
	carrier, backend     uint64
	sink, server, client uint64
	events               <-chan links.NetworkPayload
	carrierNetwork       gonnect.Network
	serverConfig         map[string]any
	clientConfig         map[string]any
	out                  gonnect.Network
	tcp, udp             net.Conn
}

func TestVLESSWorkspaceNodeIsolation(t *testing.T) {
	profiles := []struct {
		name, packetEncoding string
		options              map[string]any
	}{
		{name: "raw", packetEncoding: "native"},
		{name: "websocket", packetEncoding: "packetaddr", options: map[string]any{"network": "ws", "host": "isolation.test", "path": "/tunnel"}},
		{name: "grpc", options: map[string]any{"network": "grpc", "host": "isolation.test", "serviceName": "Isolation", "grpcMode": "multi"}},
		{name: "xhttp", packetEncoding: "xudp", options: map[string]any{"network": "xhttp", "host": "isolation.test", "xhttpMode": "packet-up", "path": "/upload", "downloadPath": "/download"}},
		{name: "xray-mux", packetEncoding: "xudp", options: map[string]any{"muxProtocol": "xray", "muxMaxConnections": 1, "muxMaxStreams": 4}},
		{name: "yamux", options: map[string]any{"muxProtocol": "yamux", "muxMaxConnections": 1, "muxMaxStreams": 4}},
		{name: "mkcp", packetEncoding: "native", options: map[string]any{"network": "kcp"}},
		{name: "signed-reality", packetEncoding: "xudp", options: map[string]any{"tlsEnabled": true, "security": "reality", "serverName": "isolation.test"}},
	}
	sys := e2etest.NewDebugSystem()
	sys.OutNetwork = gonnect.DefaultNetwork(nil)
	secrets := e2etest.NewSecretsStorage()
	logs := logging.NewDebugLogFactory(128)
	rc := isolationReceiverClass{created: make(chan *networktest.Receiver, 1)}
	engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, nil, []pasta.NodeClass{rc}, e2etest.NewTestDebugPool(t), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
	})
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	native := e.AddNode("almagest/OutNetwork", "native carrier")
	certificate := isolationRealityCertificate(t)
	addSink := func(name string) (uint64, <-chan links.NetworkPayload) {
		id := e.AddNode(rc.ClassName(), name)
		return id, (<-rc.created).Events
	}

	var pairs []*isolationPair
	for wave := range 2 {
		for i, profile := range profiles {
			name := fmt.Sprintf("%s-%d", profile.name, wave)
			p := &isolationPair{name: name, credential: uuid.Must(uuid.NewV4()), address: "127.0.0.1:8443"}
			p.backend = e.AddNode("almagest/MockNetwork", name+" backend")
			probe, backendEvents := addSink(name + " backend probe")
			isolationLink(e, p.backend, probe, "Network")
			backend := networktest.ReceivePayload(t, backendEvents).Network
			p.carrier, p.carrierNetwork = p.backend, backend
			if (i+wave)%2 == 0 {
				p.carrier, p.carrierNetwork = native, sys.OutNetwork
				p.address = "127.0.0.1:0"
			}
			p.sink, p.events = addSink(name + " client probe")
			serveIsolationBackend(t, backend, name, profile.packetEncoding != "")
			secrets.SetSecret(name, storage.Secret{Value: p.credential.String()}, name+" server", name+" client")
			user := formular.ArrayElementValue{ID: "peer", Template: "user", Values: map[string]any{"uuidSecret": name}}
			p.serverConfig = map[string]any{"tlsEnabled": false, "udpEnabled": profile.packetEncoding != "", "users": []formular.ArrayElementValue{user}}
			p.clientConfig = map[string]any{"tlsEnabled": false, "udpEnabled": profile.packetEncoding != "", "uuidSecret": name}
			maps.Copy(p.serverConfig, profile.options)
			maps.Copy(p.clientConfig, profile.options)
			if profile.packetEncoding != "" {
				p.clientConfig["packetEncoding"] = profile.packetEncoding
			}
			switch profile.name {
			case "mkcp":
				p.clientConfig["mkcpSeed"], p.serverConfig["mkcpSeed"] = name, name
			case "signed-reality":
				p.configureSignedReality(t, secrets, backend, certificate)
				p.clientConfig["flow"], user.Values["flow"] = wire.FlowVision, wire.FlowVision
			}
			t.Cleanup(p.closeStreams)
			pairs = append(pairs, p)
		}
	}
	first, second := pairs[:len(profiles)], pairs[len(profiles):]
	for _, p := range first {
		p.create(e)
	}
	runIsolationTraffic(t, first, func() {
		for _, p := range second {
			p.create(e)
		}
	})
	runIsolationTraffic(t, pairs, func() {
		// The two raw listeners must reject each other's UUID even while both
		// accounts are active in the workspace.
		first[0].rejectCredential(t, second[0].credential)
		second[0].rejectCredential(t, first[0].credential)
	})
	runIsolationTraffic(t, second, func() {
		for _, p := range first {
			p.remove(e, true)
		}
		for _, p := range first {
			p.create(e)
		}
	})
	runIsolationTraffic(t, pairs, nil)
	runIsolationTraffic(t, first, func() {
		for _, p := range second {
			p.remove(e, false)
		}
	})
	for _, p := range first {
		p.remove(e, false)
	}
}

func isolationLink(e *e2etest.NodeE2E, provider, consumer uint64, port string) {
	e.T.Helper()
	e.MustAddTypedLinkByPortName(links.TypeNetwork, provider, "left", "Network", consumer, "right", port)
}

func (p *isolationPair) create(e *e2etest.NodeE2E) {
	t := e.T
	t.Helper()
	p.server = e.AddNode(vless.NodeTypeVlessServer, p.name+" server")
	e.SubscribeMenus(p.server)
	p.serverConfig["address"] = p.address
	applyConfig(e, p.server, p.serverConfig)
	isolationLink(e, p.backend, p.server, "proxy")
	isolationLink(e, p.carrier, p.server, "listen")
	testkit.Eventually(t, func() bool {
		if item, ok := e.MenuItem(p.server, "config", "configError"); ok {
			t.Fatalf("%s server config: %s", p.name, item.Text)
		}
		snapshot, ok := e.Engine.NodeSnapshot("main", p.server)
		if !ok {
			return false
		}
		if p.address != "127.0.0.1:0" {
			return snapshot.Label == p.address
		}
		host, port, err := net.SplitHostPort(snapshot.Label)
		if err != nil || host != "127.0.0.1" || port == "" || port == "0" {
			return false
		}
		p.address = snapshot.Label
		return true
	}, "%s listener to bind", p.name)

	p.client = e.AddNode(vless.NodeTypeVlessClient, p.name+" client")
	e.SubscribeMenus(p.client)
	p.clientConfig["address"] = p.address
	applyConfig(e, p.client, p.clientConfig)
	isolationLink(e, p.client, p.sink, "Network")
	isolationLink(e, p.carrier, p.client, "out")
	if item, ok := e.MenuItem(p.client, "config", "configError"); ok {
		t.Fatalf("%s client config: %s", p.name, item.Text)
	}
	p.out = networktest.ReceivePayload(t, p.events).Network
}

func (p *isolationPair) remove(e *e2etest.NodeE2E, serverFirst bool) {
	t := e.T
	t.Helper()
	first, second := p.client, p.server
	if serverFirst {
		first, second = p.server, p.client
	}
	for _, node := range []uint64{first, second} {
		e.Engine.RemoveNode("main", node)
		if _, exists := e.Engine.NodeSnapshot("main", node); exists {
			t.Fatalf("%s: deleted node %d still exists", p.name, node)
		}
		if node == p.server {
			p.waitListenerReleased(t)
		} else {
			requireClosedConnection(t, p.tcp)
			if p.udp != nil {
				requireClosedConnection(t, p.udp)
			}
			p.closeStreams()
			ctx, cancel := context.WithTimeout(t.Context(), isolationTimeout)
			conn, err := p.out.Dial(ctx, "tcp", isolationDestination)
			cancel()
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("%s: dial through deleted client = %v, want closed network", p.name, err)
			}
		}
	}
}

func (p *isolationPair) waitListenerReleased(t *testing.T) {
	t.Helper()
	testkit.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), isolationTimeout)
		defer cancel()
		var listener io.Closer
		var err error
		if p.serverConfig["network"] == "kcp" {
			listener, err = p.carrierNetwork.ListenPacket(ctx, "udp4", p.address)
		} else {
			listener, err = p.carrierNetwork.Listen(ctx, "tcp", p.address)
		}
		if err != nil {
			return false
		}
		return listener.Close() == nil
	}, "%s listener %s to be released", p.name, p.address)
}

func (p *isolationPair) closeStreams() {
	for _, c := range []net.Conn{p.tcp, p.udp} {
		if c != nil {
			_ = c.Close()
		}
	}
	p.tcp, p.udp = nil, nil
}

func (p *isolationPair) rejectCredential(t *testing.T, credential uuid.UUID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), isolationTimeout)
	defer cancel()
	raw, err := p.carrierNetwork.Dial(ctx, "tcp", p.address)
	if err != nil {
		t.Fatalf("%s: dial for credential check: %v", p.name, err)
	}
	defer raw.Close() //nolint:errcheck
	conn := wire.NewConn(raw, credential, vmess.CommandTCP, M.ParseSocksaddr(isolationDestination), "")
	if err := conn.SetWriteDeadline(time.Now().Add(isolationTimeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("probe")); err != nil {
		t.Fatalf("%s: write credential check: %v", p.name, err)
	}
	requireClosedConnection(t, conn)
}

func runIsolationTraffic(t *testing.T, pairs []*isolationPair, mutate func()) {
	t.Helper()
	stop := make(chan struct{})
	started := make(chan error, len(pairs))
	finished := make(chan error, len(pairs))
	var workers sync.WaitGroup
	defer workers.Wait()
	stopTraffic := sync.OnceFunc(func() { close(stop) })
	defer stopTraffic()
	for _, pair := range pairs {
		workers.Go(func() {
			err := pair.exercise(t.Context(), true)
			started <- err
			if err != nil {
				return
			}
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					finished <- pair.exercise(t.Context(), true)
					return
				case <-tick.C:
					if err := pair.exercise(t.Context(), false); err != nil {
						finished <- err
						return
					}
				}
			}
		})
	}
	for range pairs {
		if err := <-started; err != nil {
			t.Fatal(err)
		}
	}
	if mutate != nil {
		mutate()
	}
	stopTraffic()
	for range pairs {
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}
}

func (p *isolationPair) exercise(parent context.Context, fresh bool) error {
	ctx, cancel := context.WithTimeout(parent, isolationTimeout)
	defer cancel()
	if p.tcp == nil {
		tcp, err := p.out.Dial(ctx, "tcp", isolationDestination)
		if err != nil {
			return fmt.Errorf("%s: open persistent TCP: %w", p.name, err)
		}
		p.tcp = tcp
	}
	if err := p.exchange(p.tcp, false); err != nil {
		return fmt.Errorf("%s: persistent TCP: %w", p.name, err)
	}
	if p.clientConfig["udpEnabled"] == true {
		if p.udp == nil {
			udp, err := p.out.PacketDial(ctx, "udp4", isolationDestination)
			if err != nil {
				return fmt.Errorf("%s: open UDP: %w", p.name, err)
			}
			p.udp = udp
		}
		if err := p.exchange(p.udp, true); err != nil {
			return fmt.Errorf("%s: persistent UDP: %w", p.name, err)
		}
	}
	if fresh {
		conn, err := p.out.Dial(ctx, "tcp", isolationDestination)
		if err != nil {
			return fmt.Errorf("%s: open fresh TCP: %w", p.name, err)
		}
		defer conn.Close() //nolint:errcheck
		if err := p.exchange(conn, false); err != nil {
			return fmt.Errorf("%s: fresh TCP: %w", p.name, err)
		}
	}
	return nil
}

func (p *isolationPair) exchange(conn net.Conn, packet bool) error {
	const request = "probe"
	want := p.name + "/" + request
	if err := conn.SetDeadline(time.Now().Add(isolationTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte(request)); err != nil {
		return err
	}
	reply := make([]byte, len(want)+1)
	var n int
	var err error
	if packet {
		n, err = conn.Read(reply)
	} else {
		n, err = io.ReadFull(conn, reply[:len(want)])
	}
	if err != nil {
		return err
	}
	if got := string(reply[:n]); got != want {
		return fmt.Errorf("reply %q, want %q", got, want)
	}
	return nil
}

func serveIsolationBackend(t *testing.T, network gonnect.Network, name string, udp bool) {
	t.Helper()
	listener, err := network.Listen(t.Context(), "tcp", isolationDestination)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close() //nolint:errcheck
				response := []byte(name + "/probe")
				request := response[len(name)+1:]
				for {
					if _, err := io.ReadFull(conn, request); err != nil {
						return
					}
					if _, err := conn.Write(response); err != nil {
						return
					}
				}
			}()
		}
	}()
	if udp {
		socket, err := network.ListenPacket(t.Context(), "udp4", isolationDestination)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		go func() {
			prefix := name + "/"
			reply := make([]byte, len(prefix)+64)
			copy(reply, prefix)
			for {
				n, from, err := socket.ReadFrom(reply[len(prefix):])
				if err != nil {
					return
				}
				_, _ = socket.WriteTo(reply[:len(prefix)+n], from)
			}
		}()
	}
}

func isolationRealityCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// REALITY needs room in the target's Certificate record for the signature.
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	for i := range 70 {
		cert.DNSNames = append(cert.DNSNames, fmt.Sprintf("%d.%s.test", i, strings.Repeat("x", 48)))
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (p *isolationPair) configureSignedReality(t *testing.T, secrets *e2etest.SecretsStorage, backend gonnect.Network, cert tls.Certificate) {
	t.Helper()
	const target = "127.0.0.1:8444"
	listener, err := backend.Listen(t.Context(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewUnstartedServer(nil)
	_ = site.Listener.Close()
	site.Listener = listener
	// The target sees EOF when REALITY takes over the handshake.
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	site.StartTLS()
	t.Cleanup(site.Close)

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	verify, _ := mldsa65.NewKeyFromSeed(&seed)
	encode := base64.RawURLEncoding.EncodeToString
	secrets.SetSecret(p.name+" key", storage.Secret{Value: encode(key.Bytes())}, p.name+" server")
	secrets.SetSecret(p.name+" seed", storage.Secret{Value: encode(seed[:])}, p.name+" server")
	p.serverConfig["privateKeySecret"] = p.name + " key"
	p.serverConfig["mldsa65SeedSecret"] = p.name + " seed"
	p.serverConfig["realityTarget"] = target
	p.clientConfig["publicKey"] = encode(key.PublicKey().Bytes())
	p.clientConfig["mldsa65Verify"] = encode(verify.Bytes())
}
