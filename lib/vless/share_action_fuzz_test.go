package vless

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/pasta/pasta"
	"golang.org/x/crypto/cryptobyte"
)

type shareExportFuzzSecrets struct {
	storage.SecretsStorage
	echKeys string
}

func (s shareExportFuzzSecrets) GetSecret(key, node string) (storage.Secret, error) {
	if node != "server" && node != "client" {
		return storage.Secret{}, storage.ErrSecretAccessDenied
	}
	switch key {
	case "uuid":
		return storage.Secret{Value: "00112233-4455-4677-8899-aabbccddeeff"}, nil
	case "uuid-bridge":
		return storage.Secret{Value: "11223344-5566-4788-99aa-bbccddeeff00"}, nil
	case "uuid-access":
		return storage.Secret{Value: "22334455-6677-4899-aabb-ccddeeff1122"}, nil
	case "empty":
		return storage.Secret{}, nil
	case "private":
		return storage.Secret{Value: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, nil
	case "seed":
		return storage.Secret{Value: base64.RawURLEncoding.EncodeToString(make([]byte, mlkem.SeedSize))}, nil
	case "mldsa-seed":
		return storage.Secret{Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}, nil
	case "bad-private":
		return storage.Secret{Value: "invalid"}, nil
	case "ech":
		return storage.Secret{Value: s.echKeys}, nil
	default:
		return storage.Secret{}, storage.ErrSecretAccessDenied
	}
}

func FuzzVLESSShareProfileExport(f *testing.F) {
	for _, seed := range []struct {
		mode     uint8
		endpoint string
		row      string
	}{
		{0, "public.test:443", "ordinary"},
		{1, "public.test:443", "bridge"},
		{2, "public.test:443", "access"},
		{3, "public.test:443", "empty"},
		{4, "", "ordinary"},
		{5, "public.test:443", "unknown"},
		{6, "[2001:db8::1]:443", "ordinary"},
		{7, "bad endpoint", "ordinary"},
		{8, "", ""},
		{16, "public.test:443", "ordinary"},
		{17, "public.test:443", "bridge"},
		{18, "public.test:443", "ordinary"},
		{48, "public.test:443", "ordinary"},
		{80, "public.test:443", "ordinary"},
		{32, "public.test:443", "ordinary"},
		{64, "public.test:443", "ordinary"},
		{128, "public.test:443", "ordinary"},
		{129, "public.test:443", "ordinary"},
		{130, "public.test:443", "ordinary"},
		{128, "public.test:443", "bridge"},
	} {
		f.Add(seed.mode, seed.endpoint, seed.row)
	}
	serverWorkspace := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	clientWorkspace := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	f.Cleanup(func() { serverWorkspace.Close(); clientWorkspace.Close() })
	serverID, err := serverWorkspace.AddNode(&pasta.BasicNode{}, NodeTypeVlessServer, "server")
	if err != nil {
		f.Fatal(err)
	}
	clientID, err := clientWorkspace.AddNode(&pasta.BasicNode{}, NodeTypeVlessClient, "client")
	if err != nil {
		f.Fatal(err)
	}
	echKey := newECHTestKey(f)
	var echWire cryptobyte.Builder
	echWire.AddUint16LengthPrefixed(func(dst *cryptobyte.Builder) { dst.AddBytes(echKey.PrivateKey) })
	echWire.AddUint16LengthPrefixed(func(dst *cryptobyte.Builder) { dst.AddBytes(echKey.Config) })
	echBytes, err := echWire.Bytes()
	if err != nil {
		f.Fatal(err)
	}
	runtime := encryptionTestRuntime{secrets: shareExportFuzzSecrets{echKeys: base64.StdEncoding.EncodeToString(echBytes)}}
	f.Fuzz(func(t *testing.T, mode uint8, endpoint, row string) {
		if len(endpoint)+len(row) > 4096 {
			return
		}
		server := mode&8 == 0
		c := defaults(server)
		c.tlsEnabled = mode&1 != 0
		c.security = ""
		c.mux.Protocol = streammux.SingAuto
		if server {
			c.udpEnabled = true
			if mode&128 != 0 {
				c.security, c.serverName, c.target, c.privateKeySecret = "reality", "relay.test", "backend.test:443", "private"
				c.tlsEnabled = true
				c.mux.Protocol = "none"
				if mode&2 != 0 {
					c.seedSecret = "mldsa-seed"
				}
			}
			if mode&32 != 0 && mode&16 == 0 {
				c.echKeySecret = "ech"
				c.tlsEnabled = true
			}
			if mode&16 != 0 {
				c.tlsEnabled = true
				c.decryption = encMethod + ".random.15-30s"
				c.decryptionSecret = "private"
				if mode&32 != 0 {
					c.decryptionSecret = "bad-private"
				} else if mode&64 != 0 {
					c.decryptionSecret = "seed"
				}
			}
			c.users = []user{
				{ID: "ordinary", Name: "ordinary user", Secret: "uuid"},
				{ID: "bridge", Name: "bridge user", Secret: "uuid-bridge", Reverse: roleBridge},
				{ID: "access", Name: "access user", Secret: "uuid-access", Reverse: roleAccess},
				{ID: "empty", Name: "empty user", Secret: "empty"},
			}
		} else {
			c.uuidSecret = "uuid"
		}
		id, w := serverID, serverWorkspace
		if !server {
			id, w = clientID, clientWorkspace
		}
		n := settings{Base: nodekit.Base{W: w, ID: id, Runtime: runtime}, config: c}
		o := ShareOptions{Endpoint: endpoint, Row: row}
		if mode&2 != 0 && mode&128 == 0 {
			o.Security = "none"
		}
		if mode&4 != 0 {
			o.Security = "tls"
		}
		if mode&64 != 0 && mode&16 == 0 {
			o.ServerName = "relay.test"
		}
		if mode&128 != 0 && mode&1 != 0 {
			o.ServerName = "relay.test"
		}
		p, err := n.exportProfile(o)
		if err != nil {
			if (mode == 32 || mode == 128 || mode == 129 || mode == 130) && endpoint == "public.test:443" && row == "ordinary" {
				t.Fatalf("valid protected listener export: %v", err)
			}
			return
		}
		if p.server || len(p.users) != 0 || p.decryption != "none" || p.decryptionSecret != "" {
			t.Fatal("share export retained server-only profile data")
		}
		if server && (p.stream.Headers != "" || p.stream.MaxBufferedPosts != 0 || len(p.fallbacks) != 0) {
			t.Fatal("share export retained listener-only transport data")
		}
		text, err := p.export(o)
		if err != nil {
			if (mode == 32 || mode == 128 || mode == 129 || mode == 130) && endpoint == "public.test:443" && row == "ordinary" {
				t.Fatalf("valid protected share link export: %v", err)
			}
			return
		}
		decoded, err := parseShare(text)
		if err != nil || decoded.id != p.id {
			t.Fatalf("exported profile could not be parsed with the same identity: %v", err)
		}
		if mode == 130 && endpoint == "public.test:443" && row == "ordinary" &&
			(p.verifyKey == "" || decoded.verifyKey != p.verifyKey) {
			t.Fatal("signed REALITY export lost its verification key")
		}
	})
}

func FuzzVLESSRealityShareSelection(f *testing.F) {
	for _, seed := range []struct {
		mode uint8
		name string
		id   string
	}{
		{0, "", ""},
		{0, "relay.test", ""},
		{0, "other.test", ""},
		{1, "", ""},
		{1, "relay.test", "a1b2"},
		{2, "relay.test", "a1b2"},
		{2, "alt.test", ""},
		{3, "alt.test", "a1b2"},
		{3, "alt.test", "ffff"},
		{3, "alt.test", "a1b"},
		{4, "", ""},
		{5, "alt.test", ""},
		{6, "relay.test", "a1b2"},
		{7, "alt.test", "a1b2"},
		{7, "relay.test", "ffff"},
		{7, "relay.test", "a1b"},
	} {
		f.Add(seed.mode, seed.name, seed.id)
	}
	f.Fuzz(func(t *testing.T, mode uint8, name, id string) {
		if len(name)+len(id) > 1024 {
			return
		}
		p := shareProfile{config: defaults(true)}
		p.security = "reality"
		p.serverName, p.shortID = "relay.test", ""
		p.serverNames, p.shortIDs = []string{"relay.test"}, []string{""}
		if mode&1 != 0 {
			p.serverNames = append(p.serverNames, "alt.test")
		}
		if mode&2 != 0 {
			p.shortIDs = append(p.shortIDs, "a1b2")
		}
		policy, err := p.listenerPolicy()
		if err != nil {
			t.Fatal(err)
		}
		o := ShareOptions{ServerName: name}
		if mode&4 != 0 {
			o.ShortID = &id
		}
		err = p.selectRealityPeer(policy, o)
		if err != nil {
			return
		}
		selectedName := name
		if selectedName == "" {
			if len(policy.names) != 1 {
				t.Fatal("ambiguous REALITY name accepted")
			}
			selectedName = "relay.test"
		}
		selectedID := id
		if o.ShortID == nil {
			if len(policy.ids) != 1 {
				t.Fatal("ambiguous REALITY short ID accepted")
			}
			selectedID = ""
		}
		wireID, decodeErr := decodeShortID(selectedID)
		if decodeErr != nil || !policy.names[selectedName] || !policy.ids[wireID] ||
			p.serverName != selectedName || p.shortID != selectedID ||
			p.serverNames != nil || p.shortIDs != nil || p.seedSecret != "" ||
			p.minClientVer != "" || p.maxClientVer != "" || p.maxTimeDiff != 0 {
			t.Fatal("REALITY share selected an unconfigured peer or retained server-only settings")
		}
	})
}

type shareActionFuzzEngine struct {
	target *settings
	drop   bool
}

func (e *shareActionFuzzEngine) SendInboxesAndWait(_ string, messages []pasta.InboxMessage) bool {
	if e.target == nil || len(messages) != 1 {
		return false
	}
	if e.drop {
		return true
	}
	r, ok := messages[0].Payload.(*shareRequest)
	if !ok {
		return false
	}
	r.run(e.target)
	return true
}

func FuzzVLESSShareActions(f *testing.F) {
	const link = "vless://example@relay.test:443?type=ws&path=%2Frelay&security=tls"
	const xhttp = "vless://example@relay.test:443?type=xhttp&mode=stream-up&security=tls&extra="
	for _, seed := range []struct {
		mode  uint8
		uri   string
		local string
	}{
		{0, link, ""},
		{0, link, "wrapper.test:8443"},
		{0, link, "wrapper.test:0"},
		{0, link + "&ech=bootstrap-dns", "wrapper.test:8443"},
		{0, link + "&pcs=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "wrapper.test:8443"},
		{0, xhttp + url.QueryEscape(`{"headers":{"X-ID":"private"},"downloadSettings":{"address":"relay.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"relay.test"},"xhttpSettings":{"extra":{"headers":{"X-Download":"private"}}}}}`), ""},
		{0, xhttp + url.QueryEscape(`{"downloadSettings":{"address":"relay.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"other.test","fingerprint":"firefox"}}}`), "wrapper.test:8443"},
		{0, "vless://example@relay.test:443?type=xhttp&mode=stream-one&security=tls&alpn=h3", "wrapper.test:8443"},
		{1, link, ""},
		{2, link, ""},
		{3, link, ""},
		{4, link, ""},
		{8, link, ""},
		{16, link, ""},
		{32, link, ""},
		{64, link, ""},
		{0, "vless://bad", ""},
	} {
		f.Add(seed.mode, seed.uri, seed.local)
	}
	f.Fuzz(func(t *testing.T, mode uint8, uri, local string) {
		if len(uri)+len(local) > 16<<10 {
			return
		}
		method := [4]string{"vless_preview", "vless_import", "vless_export", "unknown"}[mode%4]
		client, server := &settings{config: defaults(false)}, &settings{config: defaults(true)}
		engine := &shareActionFuzzEngine{target: client}
		if mode&16 != 0 {
			engine.target = server
		}
		if mode&32 != 0 {
			engine.target = nil
		}
		engine.drop = mode&64 != 0
		action := ShareAction{Node: 1, URI: uri, ShareOptions: ShareOptions{LocalEndpoint: local}}
		if mode&8 != 0 {
			action.Endpoint = "unexpected.test:443"
		}
		got, err := RunShareAction(engine, method, action)
		if engine.target == nil || engine.drop {
			if err == nil {
				t.Fatal("unavailable workspace accepted a share action")
			}
			if _, bindErr := BindShareTarget(engine, action.Node); bindErr == nil {
				t.Fatal("unavailable share dialog target was bound")
			}
			return
		}
		bound, bindErr := BindShareTarget(engine, action.Node)
		if bindErr != nil || bound.owner != engine.target || bound.Server != engine.target.config.server {
			t.Fatalf("share dialog bound to a different node: %v", bindErr)
		}
		boundText, boundErr := bound.Run(method, action)
		if got != boundText || (err == nil) != (boundErr == nil) {
			t.Fatalf("bound and direct share actions disagree: %q, %v versus %q, %v", got, err, boundText, boundErr)
		}
		if method == "vless_preview" && engine.target == client && action.Endpoint == "" {
			p, parseErr := parseShare(uri)
			if parseErr == nil {
				_, summary, previewErr := p.preview(local)
				if got != summary || (err == nil) != (previewErr == nil) {
					t.Fatalf("share action preview differs from parsed profile: %q, %v versus %q, %v", got, err, summary, previewErr)
				}
			} else if err == nil {
				t.Fatal("share action accepted a malformed URI")
			}
		}
		engine.target = &settings{config: defaults(false)}
		if _, err := bound.Run(method, action); err == nil {
			t.Fatal("replaced share dialog node accepted a stale action")
		}
	})
}
