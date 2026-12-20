package amnezianodes

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	wgoamnezia "github.com/asciimoth/wgo/amnesia"
)

type amneziaStatefulClient interface {
	StartImport(input string, options wgoamnezia.NegotiationOptions) (*wgoamnezia.ImportSession, error)
}

type amneziaAPIRoundTripper struct {
	base http.RoundTripper
	logf func(string, ...any)
	next atomic.Uint64
}

func newAmneziaAPIRoundTripper(base http.RoundTripper, logf func(string, ...any)) *amneziaAPIRoundTripper {
	return &amneziaAPIRoundTripper{base: base, logf: logf}
}

func (t *amneziaAPIRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	requestNumber := t.next.Add(1)
	kind := amneziaAPIRequestKind(request)
	host := ""
	tlsEnabled := false
	requestID := ""
	if request != nil {
		requestID = request.Header.Get("X-Client-Request-ID")
		if request.URL != nil {
			host = request.URL.Host
			tlsEnabled = request.URL.Scheme == "https"
		}
	}
	amneziaAPILog(
		t.logf,
		"Amnezia API request started: request=%d kind=%s method=%s host=%q tls=%t request_id=%q",
		requestNumber, kind, amneziaAPIRequestMethod(request), host, tlsEnabled, requestID,
	)
	started := time.Now()
	response, err := t.base.RoundTrip(request)
	duration := time.Since(started).Round(time.Millisecond)
	if err != nil {
		amneziaAPILog(
			t.logf,
			"Amnezia API request failed: request=%d kind=%s host=%q duration=%s error_type=%T context_cancelled=%t",
			requestNumber, kind, host, duration, err, request != nil && request.Context().Err() != nil,
		)
		return response, err
	}
	status := 0
	if response != nil {
		status = response.StatusCode
	}
	amneziaAPILog(
		t.logf,
		"Amnezia API response received: request=%d kind=%s host=%q status=%d duration=%s",
		requestNumber, kind, host, status, duration,
	)
	return response, nil
}

func (t *amneziaAPIRoundTripper) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (n *amneziaNode) importAmneziaProfile(
	ctx context.Context,
	client Client,
	input string,
	options wgoamnezia.NegotiationOptions,
) (*wgoamnezia.Profile, error) {
	stateful, ok := client.(amneziaStatefulClient)
	if !ok {
		n.logAmneziaClientState("ready", "requesting", wgoamnezia.InputFormatServiceKey)
		profile, err := client.ImportNonInteractive(ctx, input, options)
		if err != nil {
			n.logAmneziaClientFailure(err, wgoamnezia.InputFormatServiceKey, "failed")
			return nil, err
		}
		n.logAmneziaClientState("requesting", "complete", wgoamnezia.InputFormatServiceKey)
		n.logAmneziaProfileReceived(profile, wgoamnezia.InputFormatServiceKey)
		return profile, nil
	}

	session, err := stateful.StartImport(input, options)
	if err != nil {
		n.logDebugf("Amnezia API client import initialization failed: error_type=%T", err)
		n.logAmneziaClientState("ready", "failed", wgoamnezia.InputFormatServiceKey)
		return nil, err
	}
	format := session.Format()
	currentState := amneziaNegotiationStateText(session.State())
	n.logDebugf("Amnezia API client import initialized: format=%s state=%s", format, currentState)
	n.logAmneziaClientState(currentState, "requesting", format)
	step, err := session.Next(ctx)
	if err != nil {
		n.logAmneziaClientFailure(err, format, amneziaNegotiationStateText(session.State()))
		return nil, err
	}
	nextState := amneziaNegotiationStateText(step.State)
	n.logAmneziaClientState("requesting", nextState, format)
	if step.Interaction != nil {
		n.logDebugf(
			"Amnezia API client interaction received: format=%s kind=%s attempt=%d captcha_present=%t",
			format, step.Interaction.Kind, step.Interaction.Attempt, step.Interaction.Captcha != nil,
		)
	}
	if step.Profile == nil {
		n.logAmneziaProfileReceived(nil, format)
		return nil, errors.New("amnezia API client import returned no profile")
	}
	n.logAmneziaProfileReceived(step.Profile, format)
	return step.Profile, nil
}

func (n *amneziaNode) logAmneziaClientFailure(err error, format wgoamnezia.InputFormat, state string) {
	var apiError *wgoamnezia.APIError
	if errors.As(err, &apiError) {
		n.logDebugf(
			"Amnezia API client gateway error received: format=%s code=%s status=%d",
			format, apiError.Code, apiError.HTTPStatus,
		)
	}
	var protocolError *wgoamnezia.ProtocolError
	if errors.As(err, &protocolError) {
		n.logDebugf(
			"Amnezia API client protocol failure: format=%s operation=%q error_type=%T",
			format, protocolError.Op, protocolError.Err,
		)
	}
	var interaction *wgoamnezia.InteractionRequiredError
	if errors.As(err, &interaction) {
		n.logDebugf(
			"Amnezia API client interaction required: format=%s kind=%s attempt=%d captcha_present=%t",
			format, interaction.Request.Kind, interaction.Request.Attempt, interaction.Request.Captcha != nil,
		)
	}
	n.logDebugf("Amnezia API client state changed: format=%s previous=requesting current=%s error_type=%T", format, state, err)
}

func (n *amneziaNode) logAmneziaClientState(previous, current string, format wgoamnezia.InputFormat) {
	n.logDebugf("Amnezia API client state changed: format=%s previous=%s current=%s", format, previous, current)
}

func (n *amneziaNode) logAmneziaProfileReceived(profile *wgoamnezia.Profile, format wgoamnezia.InputFormat) {
	if profile == nil {
		n.logDebugf("Amnezia API client profile received: format=%s profile_present=false", format)
		return
	}
	endpointHost, endpointPort := amneziaEndpointHostPort(profile.Peer.Endpoint)
	n.logDebugf(
		"Amnezia API client profile received: format=%s profile_present=true name=%q hostname=%q country=%q endpoint_host=%q endpoint_port=%q peer_public_key=%s addresses=%v dns=%v allowed_ips=%v pre_connect_actions=%d amneziawg_version=%q",
		format, profile.Name, profile.HostName, profile.API.ServerCountryCode, endpointHost, endpointPort,
		profile.Peer.PublicKey, profile.Interface.Addresses, profile.Interface.DNS, profile.Peer.AllowedIPs,
		len(profile.PreConnect), profile.AmneziaWG.ProtocolVersion,
	)
}

func amneziaEndpointHostPort(endpoint string) (string, string) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return "", ""
	}
	return host, port
}

func amneziaNegotiationStateText(state wgoamnezia.NegotiationState) string {
	switch state {
	case wgoamnezia.NegotiationReady:
		return "ready"
	case wgoamnezia.NegotiationRequesting:
		return "requesting"
	case wgoamnezia.NegotiationAwaitingInteraction:
		return "awaiting-interaction"
	case wgoamnezia.NegotiationComplete:
		return "complete"
	case wgoamnezia.NegotiationFailed:
		return "failed"
	default:
		return "unknown"
	}
}

func amneziaAPIRequestKind(request *http.Request) string {
	if request == nil {
		return "unknown"
	}
	if request.Header.Get("X-Client-Request-ID") != "" {
		return "gateway-config"
	}
	if request.URL != nil && strings.HasSuffix(strings.TrimSuffix(request.URL.Path, "/"), "/lmbd-health") {
		return "proxy-health"
	}
	return "proxy-discovery"
}

func amneziaAPIRequestMethod(request *http.Request) string {
	if request == nil {
		return ""
	}
	return request.Method
}

func amneziaAPILog(logf func(string, ...any), format string, args ...any) {
	if logf != nil {
		logf(format, args...)
	}
}
