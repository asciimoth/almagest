package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/asciimoth/almagest/bin/api"
	"github.com/asciimoth/almagest/bin/internal/tlsplatform"
	"github.com/asciimoth/gonnect/tlspolicy"
)

func TestTLSDistrustMatchesAllNormalizedSelectorKinds(t *testing.T) {
	issuer := newTestCRLAuthority(t, "issuer", 1)
	leaf := newTestCRLLeaf(t, issuer, "leaf", 42, false)
	certDigest := sha256.Sum256(leaf.Raw)
	spkiDigest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	issuerSerial, err := asn1.Marshal(tlsIssuerSerial{Issuer: asn1.RawValue{FullBytes: leaf.RawIssuer}, Serial: leaf.SerialNumber})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := tlsplatform.Snapshot{Distrust: []tlsplatform.DistrustBlob{
		{SourceID: "der", Kind: tlsplatform.DistrustCertificateDER, Value: leaf.Raw},
		{SourceID: "cert-digest", Kind: tlsplatform.DistrustCertificateSHA256, Value: certDigest[:]},
		{SourceID: "spki", Kind: tlsplatform.DistrustSPKISHA256, Value: spkiDigest[:]},
		{SourceID: "issuer-serial", Kind: tlsplatform.DistrustIssuerSerial, Value: issuerSerial},
	}, Providers: []tlsplatform.ProviderStatus{{Source: "test", State: tlsplatform.ProviderActive, ItemCount: 4}}}
	distrust, err := parseTLSPlatformDistrust(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	matches := distrust.matches(leaf)
	if len(matches) != 4 || len(distrust.Providers) != 1 || distrust.Providers[0].State != "active" {
		t.Fatalf("matches/status = %#v / %#v", matches, distrust.Providers)
	}
	other := newTestCRLLeaf(t, issuer, "other", 43, false)
	if matches := distrust.matches(other); len(matches) != 0 {
		t.Fatalf("other certificate matches = %#v", matches)
	}
}

func TestTLSDistrustWarnsAndOmitsOSRootFromDefault(t *testing.T) {
	root := newTestCRLAuthority(t, "blocked-root", 9)
	distrust := immutableTLSDistrust{Findings: []tlsDistrustFinding{{Source: "windows:blocked", Kind: tlsplatform.DistrustCertificateDER, Value: root.cert.Raw}}}
	manager, err := openKVManagerWithOptions(t.TempDir()+"/kv.db", bboltKVManagerOptions{ImmutableTLS: immutableTLSData{
		Certs: map[string]immutableTLSCert{"os-ca:blocked": {tlsCertificateRecord: tlsCertificateRecord{PEM: root.pem}, source: api.TLSSourceOS}}, Distrust: distrust,
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close() //nolint:errcheck
	snapshot, err := manager.tlsSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	cert := findTLSCertEntry(snapshot.Certs, "os-ca:blocked")
	policy := findTLSPolicyEntry(snapshot.Policies, tlsDefaultPolicyName)
	if len(cert.DistrustMatches) != 1 || len(policy.Spec.TrustAnchors) != 0 {
		t.Fatalf("blocked root/default = %#v / %#v", cert, policy)
	}
}

func TestTLSPinnedPeerChecksProtectedDistrustAndCRLs(t *testing.T) {
	now := time.Now()
	issuer := newTestCRLAuthority(t, "pinned-peer-issuer", 1)
	good := newTestCRLLeaf(t, issuer, "good", 2, false)
	blocked := newTestCRLLeaf(t, issuer, "blocked", 3, false)
	revoked := newTestCRLLeaf(t, issuer, "revoked", 4, false)
	manager := &bboltKVManager{immutableTLS: immutableTLSData{
		Certs:    map[string]immutableTLSCert{"issuer": {tlsCertificateRecord: tlsCertificateRecord{PEM: issuer.pem}}},
		Distrust: immutableTLSDistrust{Findings: []tlsDistrustFinding{{Kind: tlsplatform.DistrustCertificateDER, Value: blocked.Raw}}},
		Revocations: parsedTestRevocations(t, "revoked", newTestCRLPEM(t, issuer, 1, now.Add(-time.Hour), now.Add(time.Hour),
			[]x509.RevocationListEntry{testRevocation(4, now.Add(-time.Minute))}, nil), now),
	}}
	for _, cert := range []*x509.Certificate{good, blocked, revoked} {
		for _, presented := range [][]*x509.Certificate{{cert, issuer.cert}, {cert}} {
			err := manager.VerifyPinnedPeer(tls.ConnectionState{PeerCertificates: presented, VerifiedChains: [][]*x509.Certificate{{cert}}})
			if (err == nil) != (cert == good) || cert == revoked && !errors.Is(err, errTLSCertificateRevoked) {
				t.Fatalf("pinned peer %s with %d presented certificates: %v", cert.Subject.CommonName, len(presented), err)
			}
		}
	}
}

func TestTLSPinnedPeerChecksIssuerWithPlatformRevocation(t *testing.T) {
	issuer := newTestCRLAuthority(t, "issuer", 1)
	leaf := newTestCRLLeaf(t, issuer, "pinned-leaf", 2, false)
	unrelated := newTestCRLAuthority(t, "issuer", 3)
	checked := 0
	manager := &bboltKVManager{immutableTLS: immutableTLSData{
		Certs: map[string]immutableTLSCert{"issuer": {tlsCertificateRecord: tlsCertificateRecord{PEM: issuer.pem}}},
		PlatformRevocation: tlsplatform.RevocationCheckerFunc(func(_ context.Context, request tlsplatform.RevocationRequest) (tlsplatform.RevocationResult, error) {
			checked++
			if len(request.Chains) != 1 || len(request.Chains[0]) != 2 ||
				!bytes.Equal(request.Chains[0][0], leaf.Raw) || !bytes.Equal(request.Chains[0][1], issuer.cert.Raw) {
				t.Fatal("platform did not receive the pinned leaf and its signing issuer")
			}
			return tlsplatform.RevocationResult{States: []tlsplatform.RevocationState{tlsplatform.RevocationRevoked}}, nil
		}),
	}}
	for _, presented := range [][]*x509.Certificate{{leaf, unrelated.cert, issuer.cert}, {leaf, unrelated.cert}} {
		state := tls.ConnectionState{PeerCertificates: presented, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if err := manager.VerifyPinnedPeer(state); !errors.Is(err, errTLSCertificateRevoked) {
			t.Fatalf("pinned leaf with %d presented certificates: %v", len(presented), err)
		}
	}
	if checked != 2 {
		t.Fatalf("platform revocation checks = %d, want 2", checked)
	}
}

func TestTLSPinnedPeerChecksDistrustOfSigningIssuer(t *testing.T) {
	issuer := newTestCRLAuthority(t, "issuer", 1)
	leaf := newTestCRLLeaf(t, issuer, "pinned-leaf", 2, false)
	unrelated := newTestCRLAuthority(t, "issuer", 3)
	state := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf, unrelated.cert, issuer.cert},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	for _, tc := range []struct {
		distrust *x509.Certificate
		wantOK   bool
	}{{unrelated.cert, true}, {issuer.cert, false}} {
		manager := &bboltKVManager{immutableTLS: immutableTLSData{
			Distrust: immutableTLSDistrust{Findings: []tlsDistrustFinding{{Kind: tlsplatform.DistrustCertificateDER, Value: tc.distrust.Raw}}},
		}}
		if err := manager.VerifyPinnedPeer(state); (err == nil) != tc.wantOK {
			t.Fatalf("pinned leaf with distrusted serial %s: %v", tc.distrust.SerialNumber, err)
		}
	}
}

func TestTLSPinnedPeerChecksIssuersAboveIntermediate(t *testing.T) {
	now := time.Now()
	root := newTestCRLAuthority(t, "root", 1)
	intermediate, key := newTestCRLIssued(t, root, "intermediate", 2, true)
	leaf := newTestCRLLeaf(t, testCRLAuthority{cert: intermediate, key: key}, "pinned-leaf", 3, false)
	state := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf, intermediate},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	manager := &bboltKVManager{immutableTLS: immutableTLSData{
		Certs: map[string]immutableTLSCert{"root": {tlsCertificateRecord: tlsCertificateRecord{PEM: root.pem}}},
	}}
	manager.immutableTLS.Distrust = immutableTLSDistrust{Findings: []tlsDistrustFinding{{
		Kind: tlsplatform.DistrustCertificateDER, Value: root.cert.Raw,
	}}}
	if err := manager.VerifyPinnedPeer(state); err == nil {
		t.Error("accepted a pinned leaf with a distrusted root")
	}
	manager.immutableTLS.Distrust = immutableTLSDistrust{}
	manager.immutableTLS.Revocations = parsedTestRevocations(t, "root", newTestCRLPEM(t, root, 1, now.Add(-time.Hour), now.Add(time.Hour),
		[]x509.RevocationListEntry{testRevocation(2, now.Add(-time.Minute))}, nil), now)
	if err := manager.VerifyPinnedPeer(state); !errors.Is(err, errTLSCertificateRevoked) {
		t.Fatalf("pinned leaf with a revoked intermediate: %v", err)
	}
	manager.immutableTLS.Revocations = parsedTestRevocations(t, "root", newTestCRLPEM(t, root, 2, now.Add(-time.Hour), now.Add(time.Hour),
		[]x509.RevocationListEntry{testRevocation(4, now.Add(-time.Minute))}, nil), now)
	if err := manager.VerifyPinnedPeer(state); err != nil {
		t.Fatalf("valid pinned chain: %v", err)
	}
}

func TestTLSDistrustManualRefreshAtomicallyRebuildsDefault(t *testing.T) {
	root := newTestCRLAuthority(t, "refresh-root", 12)
	name := "os-ca:refresh"
	certs := map[string]immutableTLSCert{name: {tlsCertificateRecord: tlsCertificateRecord{PEM: root.pem}, source: api.TLSSourceOS}}
	manager, err := openKVManagerWithOptions(t.TempDir()+"/kv.db", bboltKVManagerOptions{ImmutableTLS: immutableTLSData{
		Certs: certs, Distrust: immutableTLSDistrust{Findings: []tlsDistrustFinding{{Source: "system:block", Kind: tlsplatform.DistrustCertificateDER, Value: root.cert.Raw}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close() //nolint:errcheck
	manager.trackTLSPolicyWatcher(tlsDefaultPolicyName, "watcher")
	result, err := manager.setTLSOSData(immutableTLSData{Certs: certs, Distrust: immutableTLSDistrust{Providers: []api.TLSPlatformProviderStatus{{Source: "system", State: "active"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.policyNotifications) != 1 || len(result.policyNotifications[0].nodes) != 1 {
		t.Fatalf("notifications = %#v", result.policyNotifications)
	}
	snapshot, err := manager.tlsSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	cert := findTLSCertEntry(snapshot.Certs, name)
	policy := findTLSPolicyEntry(snapshot.Policies, tlsDefaultPolicyName)
	if cert == nil || len(cert.DistrustMatches) != 0 || policy == nil || len(policy.Spec.TrustAnchors) != 1 || policy.Spec.TrustAnchors[0].Cert != name {
		t.Fatalf("refreshed certificate/default = %#v / %#v", cert, policy)
	}
}

func TestTLSPlatformRevocationUsesSameAuthorizedChain(t *testing.T) {
	issuerA := newTestCRLAuthority(t, "issuer-a", 1)
	issuerB := newTestCRLAuthority(t, "issuer-b", 2)
	leafA := newTestCRLLeaf(t, issuerA, "leaf-a", 10, false)
	leafB := newTestCRLLeaf(t, issuerB, "leaf-b", 11, false)
	checker := tlsplatform.RevocationCheckerFunc(func(_ context.Context, request tlsplatform.RevocationRequest) (tlsplatform.RevocationResult, error) {
		return tlsplatform.RevocationResult{States: []tlsplatform.RevocationState{tlsplatform.RevocationRevoked, tlsplatform.RevocationGood}}, nil
	})
	verifier := tlsRevocationVerifier{platform: checker}
	if err := verifier.VerifyServer(tlspolicy.ServerVerification{AuthorizedChains: [][]*x509.Certificate{{leafA, issuerA.cert}, {leafB, issuerB.cert}}}); err != nil {
		t.Fatal(err)
	}
	checker = tlsplatform.RevocationCheckerFunc(func(_ context.Context, request tlsplatform.RevocationRequest) (tlsplatform.RevocationResult, error) {
		return tlsplatform.RevocationResult{States: []tlsplatform.RevocationState{tlsplatform.RevocationRevoked, tlsplatform.RevocationRevoked}}, nil
	})
	if err := (tlsRevocationVerifier{platform: checker}).VerifyServer(tlspolicy.ServerVerification{AuthorizedChains: [][]*x509.Certificate{{leafA, issuerA.cert}, {leafB, issuerB.cert}}}); !errors.Is(err, errTLSCertificateRevoked) {
		t.Fatalf("all revoked error = %v", err)
	}
}

func FuzzParseTLSPlatformDistrust(f *testing.F) {
	issuer := newTestCRLAuthority(f, "fuzz-distrust-issuer", 1)
	certificate := newTestCRLLeaf(f, issuer, "fuzz-distrust-leaf", 42, false)
	certDigest := sha256.Sum256(certificate.Raw)
	spkiDigest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	issuerSerial, err := asn1.Marshal(tlsIssuerSerial{Issuer: asn1.RawValue{FullBytes: certificate.RawIssuer}, Serial: certificate.SerialNumber})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint8(tlsplatform.DistrustCertificateDER), certificate.Raw)
	f.Add(uint8(tlsplatform.DistrustCertificateSHA256), certDigest[:])
	f.Add(uint8(tlsplatform.DistrustSPKISHA256), spkiDigest[:])
	f.Add(uint8(tlsplatform.DistrustIssuerSerial), issuerSerial)
	f.Add(uint8(tlsplatform.DistrustNone), []byte{})
	f.Fuzz(func(t *testing.T, kind uint8, value []byte) {
		snapshot := tlsplatform.Snapshot{Distrust: []tlsplatform.DistrustBlob{{SourceID: "untrusted", Kind: tlsplatform.DistrustKind(kind), Value: value}}}
		distrust, parseErr := parseTLSPlatformDistrust(snapshot)
		if parseErr != nil {
			return
		}
		if len(distrust.Findings) != 1 || !bytes.Equal(distrust.Findings[0].Value, value) {
			t.Fatalf("successful parse changed selector: %#v", distrust.Findings)
		}
		owned := bytes.Clone(distrust.Findings[0].Value)
		for i := range value {
			value[i] ^= 0xff
		}
		if !bytes.Equal(distrust.Findings[0].Value, owned) {
			t.Fatal("distrust selector aliases platform input")
		}
		_ = distrust.matches(certificate)
		_ = cloneTLSDistrust(distrust)
	})
}
