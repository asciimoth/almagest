package httpnodes_test

import (
	"fmt"
	"testing"

	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta/std"
)

func TestHTTPServerMenuStringInputs(t *testing.T) {
	for _, tc := range []struct {
		field, port, input, updated string
		value, next                 any
	}{
		{"response", "Response", "linked\nresponse", "updated\nresponse", "linked\nresponse", "updated\nresponse"},
		{"host", "Host", "localhost", "127.0.0.2", "localhost", "127.0.0.2"},
		{"port", "Port", "9090", "9091", 9090, 9091},
	} {
		t.Run(tc.field, func(t *testing.T) {
			e := newHTTPE2E(t)
			server := e.addHTTPServer("server", 8080)
			e.SubscribeMenus(server)
			want := map[string]any{"host": "127.0.0.1", "port": 8080, "response": ""}
			check := func(linked bool) {
				t.Helper()
				Eventually(t, func() bool {
					for field, value := range want {
						item, ok := e.MenuItem(server, "listen", field)
						if !ok || item.Field == nil || item.Value != value || item.Readonly != (linked && field == tc.field) {
							return false
						}
						if field == "response" && (!item.Multiline || item.Placeholder != "Debug http server response") {
							return false
						}
					}
					return true
				}, "server menu values and input access")
			}
			apply := func(values map[string]any) {
				e.Engine.SendNodeFormularMsg(E2EWorkspace, server, formular.FormApplyMessage{
					MessageBase: testkit.FormMessageBase(formular.MessageFormApply, server), BlockID: "listen", Values: values,
				})
			}
			check(false)
			apply(map[string]any{"response": "menu\nresponse"})
			want["response"] = "menu\nresponse"
			check(false)
			source := e.addStringConstant("source", tc.input)
			link := e.MustAddTypedLinkByPortName(std.TypeString, source, "right", "output", server, "left", tc.port)
			want[tc.field] = tc.value
			check(true)
			// A stale form must not replace linked values. Other fields stay editable.
			values := map[string]any{"host": "127.0.0.3", "port": 8181, "response": "edited"}
			apply(values)
			for field, value := range values {
				if field != tc.field {
					want[field] = value
				}
			}
			check(true)
			e.ApplyStdConstantValue(source, tc.updated)
			want[tc.field] = tc.next
			check(true)
			e.Engine.RemoveLink(E2EWorkspace, link)
			check(false)
			apply(values)
			want = values
			check(false)
			cfg := configer.NewMemory(nil)
			if err := e.Engine.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			if got := configer.String(cfg, configer.Path{"nodes", "server", "response"}, ""); got != "edited" {
				t.Fatalf("saved response = %q", got)
			}
		})
	}
}

func TestHTTPServerResponseMenuServesBody(t *testing.T) {
	e := newHTTPE2E(t)
	port := httpTestPort()
	mock := e.AddNode(NodeTypeMockNetwork, "mock")
	server := e.addHTTPServer("server", port)
	client := e.addHTTPClient("client", port)
	e.SubscribeMenus(server, client)
	e.connectByPortName(mock, "left", "Network", server, "right", "Network")
	e.connectByPortName(mock, "left", "Network", client, "right", "Network")
	e.waitServerListening(server, fmt.Sprintf("127.0.0.1:%d", port))
	e.assertClientRequestWorks(client)
	for _, body := range []string{"menu\nbody", ""} {
		previous := e.serverLogCount(server, "listening on ")
		e.Engine.SendNodeFormularMsg(E2EWorkspace, server, formular.FormApplyMessage{
			MessageBase: testkit.FormMessageBase(formular.MessageFormApply, server), BlockID: "listen", Values: map[string]any{"response": body},
		})
		Eventually(t, func() bool { return e.serverLogCount(server, "listening on ") > previous }, "server restarts with menu response")
		e.sendClientRequest(client)
		want := body
		if want == "" {
			want = "Debug http server response"
		}
		e.waitClientResponse(client, "200 OK", want)
	}
}
