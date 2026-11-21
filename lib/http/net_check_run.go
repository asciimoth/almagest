package httpnodes

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Custom resource names and network errors can also contain URLs.
var netCheckURL = regexp.MustCompile(`(?i)https?://[^[:space:]"<>]+`)

type checkUpdate struct {
	run      uint64
	current  string
	progress uint
	line     string
	done     bool
}

type checkAttempt struct {
	resource int
	url      string
}

// Keep each configured resource distinct even when display names are the same.
func (cfg checkConfig) plan() (pings, downloads, uploads []checkAttempt) {
	for i, r := range cfg.Resources {
		if r.Ping != "" {
			pings = append(pings, checkAttempt{i, r.Ping})
		}
		if r.Download != "" {
			downloads = append(downloads, checkAttempt{i, r.Download})
		}
		if r.Upload != "" {
			uploads = append(uploads, checkAttempt{i, r.Upload})
		}
	}
	return pings, downloads, uploads
}

func runNetCheck(ctx context.Context, network NetworkCloser, tlsConfig *tls.Config, cfg checkConfig, timeout time.Duration, publish func(checkUpdate)) {
	pings, downloads, uploads := cfg.plan()
	downloadCount := min(cfg.Locations, len(downloads))
	uploadCount := min(cfg.Locations, len(uploads))
	total := len(pings) + downloadCount + uploadCount
	latencies := make([]time.Duration, len(cfg.Resources))
	for i := range latencies {
		latencies[i] = math.MaxInt64
	}

	passed, failed, completed := 0, 0, 0
	for _, phase := range []struct {
		kind  string
		tests []checkAttempt
		count int
	}{{"Ping", pings, len(pings)}, {"Download", downloads, downloadCount}, {"Upload", uploads, uploadCount}} {
		if phase.kind != "Ping" {
			slices.SortStableFunc(phase.tests, func(a, b checkAttempt) int {
				return cmp.Compare(latencies[a.resource], latencies[b.resource])
			})
		}
		success := 0
		start := completed
		for i, test := range phase.tests {
			if ctx.Err() != nil {
				return
			}
			if success == phase.count {
				break
			}
			name := netCheckURL.ReplaceAllString(cfg.Resources[test.resource].Name, "endpoint")
			title := phase.kind + " · " + name
			publish(checkUpdate{current: title, progress: uint(completed * 100 / total)})
			result, latency, err := measureNetCheck(ctx, network, tlsConfig, timeout, phase.kind, test.url)
			if ctx.Err() != nil {
				return
			}
			status := "PASS"
			if err != nil {
				failed++
				status = "FAIL"
				if result != "" {
					result += "\n"
				}
				result += netCheckURL.ReplaceAllString(err.Error(), "endpoint")
			} else {
				passed++
				success++
				if phase.kind == "Ping" {
					latencies[test.resource] = latency
				}
			}
			if phase.kind != "Ping" && latencies[test.resource] != math.MaxInt64 {
				result += fmt.Sprintf("\nSelection ping  %s", latencies[test.resource])
			}
			entry := status + "  " + title + "\n  " + strings.ReplaceAll(result, "\n", "\n  ")
			// A failed attempt consumes a progress slot only when no fallback
			// remains for that slot.
			remaining := len(phase.tests) - i - 1
			completed = start + max(success, phase.count-remaining)
			publish(checkUpdate{current: title, progress: uint(completed * 100 / total), line: entry})
		}
	}
	publish(checkUpdate{current: fmt.Sprintf("Complete · %d passed, %d failed", passed, failed), progress: 100, done: true})
}

func measureNetCheck(parent context.Context, network NetworkCloser, tlsConfig *tls.Config, timeout time.Duration, kind, target string) (string, time.Duration, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, protocol, address string) (net.Conn, error) {
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return network.Dial(dialCtx, protocol, address)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       tlsConfig,
		DisableCompression:    true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithTimeout(parent, 2*timeout+30*time.Second)
	defer cancel()
	if kind == "Ping" {
		first, _, err := measureHTTPPing(ctx, client, target)
		if err != nil {
			return "", 0, err
		}
		second, reused, err := measureHTTPPing(ctx, client, target)
		if err != nil {
			return fmt.Sprintf("First  %s", first), 0, fmt.Errorf("second request failed: %w", err)
		}
		connection := "new"
		if reused {
			connection = "reused"
		}
		return fmt.Sprintf("First  %s\nSecond  %s\nConnection  %s", first, second, connection), second, nil
	}
	if kind == "Download" {
		result, err := measureDownload(ctx, client, target)
		return result, 0, err
	}
	result, err := measureUpload(ctx, client, target)
	return result, 0, err
}

// Keep the transport failure without the request URL added by http.Client.
func doNetCheckRequest(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	if e, ok := err.(*url.Error); ok {
		return resp, e.Err
	}
	return resp, err
}

func measureDownload(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	resp, err := doNetCheckRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return "", fmt.Errorf("HTTP %s", resp.Status)
	}
	start := time.Now()
	n, err := io.CopyN(io.Discard, resp.Body, netCheckBytes)
	if err != nil {
		return "", fmt.Errorf("received %d of %d bytes: %w", n, netCheckBytes, err)
	}
	return transferRate(time.Since(start)), nil
}

func measureUpload(ctx context.Context, client *http.Client, target string) (string, error) {
	// The server may send headers before the transport finishes writing the POST.
	// Count a successful upload only after both operations succeed.
	connected := make(chan time.Time, 1)
	written := make(chan error, 1)
	trace := &httptrace.ClientTrace{
		GotConn:      func(httptrace.GotConnInfo) { connected <- time.Now() },
		WroteRequest: func(info httptrace.WroteRequestInfo) { written <- info.Err },
	}
	body := io.LimitReader(rand.Reader, netCheckBytes)
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, target, body)
	if err != nil {
		return "", err
	}
	req.ContentLength = netCheckBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := doNetCheckRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %s", resp.Status)
	}
	select {
	case err := <-written:
		if err != nil {
			return "", err
		}
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return transferRate(time.Since(<-connected)), nil
}

func transferRate(elapsed time.Duration) string {
	return fmt.Sprintf("Speed  %.2f Mbit/s\nData  %d bytes\nTime  %s", netCheckBytes*8/1e6/elapsed.Seconds(), netCheckBytes, elapsed.Round(time.Microsecond))
}

func measureHTTPPing(ctx context.Context, client *http.Client, target string) (time.Duration, bool, error) {
	var reused atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, false, err
	}
	start := time.Now()
	resp, err := doNetCheckRequest(client, req)
	if err != nil {
		return 0, false, err
	}
	elapsed := time.Since(start).Round(time.Microsecond)
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return 0, false, fmt.Errorf("HTTP %s", resp.Status)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1))
	if err != nil {
		return 0, false, err
	}
	if n != 0 {
		return 0, false, errors.New("expected an empty ping response")
	}
	return elapsed, reused.Load(), nil
}
