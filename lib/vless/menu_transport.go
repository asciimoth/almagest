package vless

import "github.com/asciimoth/formular"

func (n *settings) transportFields() (basic, advanced []formular.Item) {
	c := n.config
	host := formular.TextField("host", "HTTP host", c.stream.Host)
	noHTTP := formular.AnyStateConditions(formular.FieldEquals("network", "quic"), formular.FieldEquals("network", "kcp"),
		formular.AllStateConditions(formular.FieldEquals("network", "raw"), formular.FieldNotEquals("headerType", "http")))
	formular.ReadonlyWhen(noHTTP)(&host)
	path := formular.TextField("path", "HTTP path and query", c.stream.Path)
	formular.ReadonlyWhen(formular.AnyStateConditions(noHTTP, formular.FieldEquals("network", "grpc")))(&path)
	rawInactive := formular.AnyStateConditions(formular.FieldNotEquals("network", "raw"), formular.FieldNotEquals("headerType", "http"))
	rawOnly := formular.ReadonlyWhen(rawInactive)
	rawPaths := formular.MultilineTextField("rawHttpPaths", "RAW HTTP paths", c.stream.RawHTTPPaths, rawOnly)
	rawPaths.Help = "Enter one path per line to replace the single HTTP path. The client picks one per connection. The listener accepts any listed path."
	rawMethod := formular.TextField("rawHttpMethod", "RAW HTTP method", c.rawHTTPMethod, rawOnly)
	rawMethod.Help = "Leave empty to send GET from the client or accept any method at the listener."
	rawRequestHeaders := formular.MultilineTextField("rawHttpRequestHeaders", "RAW HTTP request headers", c.rawHTTPRequestHeaders, rawOnly)
	rawRequestHeaders.Help = "Enter one name and value per line. The client sends these headers and the listener checks them."
	rawStatus := formular.IntField("rawHttpStatus", "RAW HTTP response status", c.stream.RawHTTPStatus, rawOnly)
	rawStatus.Help = "Enter 100–599. Zero selects 200. The client requires this status and the listener sends it."
	rawHeaders := formular.MultilineTextField("rawHttpResponseHeaders", "RAW HTTP response headers", c.stream.RawHTTPResponseHeaders, rawOnly)
	rawHeaders.Help = "Enter one name and value per line. The listener sends these headers and the client checks them."
	service := formular.TextField("serviceName", "gRPC service name", c.stream.ServiceName)
	if c.server {
		service.Help = "With a plain service name, the listener accepts Tun and TunMulti. For custom methods, enter a path such as /service/One|Many with two distinct names."
	}
	formular.ReadonlyWhen(formular.FieldNotEquals("network", "grpc"))(&service)
	mode := formular.TextField("xhttpMode", "XHTTP mode", c.stream.Mode, formular.AllowedValues("auto", "stream-one", "stream-up", "packet-up"))
	mode.Help = "Cleartext links without ALPN import as HTTP/1.1. Set ALPN to select the version for a local profile. Stream-one uses one streaming POST. Stream-up uses a streaming POST and a separate GET for replies."
	formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp"))(&mode)
	seed := formular.TextField("mkcpSeed", "mKCP seed", c.stream.MKCPSeed, formular.ReadonlyWhen(formular.FieldNotEquals("network", "kcp")))
	seed.Help = "Set the seed for a single legacy mask. Leave both mKCP fields empty for the unseeded legacy format. Set Transport security to none for mKCP."
	masks := formular.MultilineTextField("mkcpMasks", "mKCP UDP masks (JSON)", c.stream.MKCPMasks,
		formular.ReadonlyWhen(formular.FieldNotEquals("network", "kcp")))
	masks.Help = "Paste the UDP array from the peer's FinalMask settings. This array takes precedence over mKCP seed. Keep the peer's order. Legacy headers are dns, dtls, srtp, utp, wechat, and wireguard. Salamander uses a password. Put xdns last. Use TXT records and a delegated domain. The client dials one UDP resolver through the out network. The client uses Address if the mask gives no resolver."
	quicOnly := formular.ReadonlyWhen(formular.FieldNotEquals("network", "quic"))
	quicSecurity := formular.TextField("quicSecurity", "QUIC packet security", c.stream.QUICPacket.Security,
		formular.AllowedValues("", "none", "aes-128-gcm", "chacha20-poly1305"), quicOnly)
	quicSecurity.Help = "Select the peer's UDP packet cipher. Leave empty to disable packet encryption."
	quicKey := formular.SecretTextField("quicKey", "QUIC packet key", c.stream.QUICPacket.Key, quicOnly)
	quicKey.Help = "Enter the peer's key if QUIC packet security uses a cipher."
	quicHeader := formular.TextField("quicHeaderType", "QUIC packet header", c.stream.QUICPacket.HeaderType,
		formular.AllowedValues("", "none", "srtp", "utp", "wechat-video", "dtls", "wireguard"), quicOnly)
	basic = []formular.Item{
		host, path, service, mode,
		seed, quicSecurity, quicKey, quicHeader,
	}
	wsOnly := formular.ReadonlyWhen(formular.FieldNotEquals("network", "ws"))
	grpcMode := formular.TextField("grpcMode", "gRPC mode", c.stream.GRPCMode, formular.AllowedValues("", "gun", "multi"), formular.ReadonlyWhen(formular.FieldNotEquals("network", "grpc")))
	if c.server {
		grpcMode.Help = "Select the mode for exported share links and for a listener with one custom method. A listener with two distinct methods selects the mode from the request path."
	}
	basic = append(basic, grpcMode)
	advanced = []formular.Item{
		menuHeading("transportOptionsHeading", "Stream transport options", formular.VisibleWhen(formular.AllStateConditions(
			formular.FieldNotEquals("network", "grpc"), formular.FieldNotEquals("network", "quic")))),
		formular.TextField("headerType", "RAW header type", c.stream.HeaderType, formular.AllowedValues("none", "http"),
			formular.ReadonlyWhen(formular.FieldNotEquals("network", "raw"))),
		rawPaths, rawMethod, rawRequestHeaders, rawStatus, rawHeaders, masks,
		formular.IntField("maxEarlyData", "Maximum WebSocket early bytes", c.stream.MaxEarlyData, wsOnly),
		formular.TextField("earlyDataHeaderName", "Early data header name", c.stream.EarlyDataHeaderName, wsOnly),
		formular.TextField("httpMethod", "HTTP method", c.stream.Method, formular.ReadonlyWhen(formular.FieldNotEquals("network", "http"))),
	}
	if !c.server {
		inactive := formular.AllStateConditions(formular.FieldNotEquals("network", "ws"), formular.FieldNotEquals("network", "http"), formular.FieldNotEquals("network", "httpupgrade"))
		advanced = append(advanced, formular.MultilineTextField("requestHeaders", "HTTP request headers", c.stream.Headers, formular.ReadonlyWhen(inactive)))
	}
	splitInactive := formular.AnyStateConditions(formular.FieldNotEquals("network", "xhttp"), formular.FieldEquals("xhttpMode", "stream-one"))
	splitOnly := formular.ReadonlyWhen(splitInactive)
	uploadLayout := formular.MultilineTextField("xhttpLayout", "XHTTP request layout (JSON)", xhttpLayoutText(c.stream.XHTTP, false),
		formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp")))
	uploadLayout.Help = "Use Xray extra keys for headers, uplinkHTTPMethod, sessionIDPlacement, seqPlacement, uplinkDataPlacement, and xPaddingBytes. Header and cookie uploads and GET require packet-up. The default padding range is 100–1000 bytes."
	downloadLayout := formular.MultilineTextField("downloadXhttpLayout", "XHTTP download request layout (JSON)", xhttpLayoutText(c.stream.DownloadXHTTP, c.stream.IndependentDownloadLayout), splitOnly)
	downloadLayout.Help = "Leave empty to use the upload layout. Enter {} for independent Xray defaults, or set the headers, session placement, and padding for the download request."
	packetOnly := formular.ReadonlyWhen(formular.AnyStateConditions(formular.FieldNotEquals("network", "xhttp"), formular.AllStateConditions(formular.FieldNotEquals("xhttpMode", "auto"), formular.FieldNotEquals("xhttpMode", "packet-up"))))
	postSize := formular.TextField("scMaxEachPostBytes", "Maximum bytes per POST", postLimit(c.stream.MaxPostBytes, c.stream.PostBytesRange).String(), packetOnly)
	postSize.Help = "Enter a size or a range, such as 512-1024. Bounds are 1–1000000 bytes. Zero selects the default."
	advanced = append(advanced, uploadLayout, postSize)
	download := []formular.Item{
		formular.TextField("downloadHost", "Download HTTP host", c.stream.DownloadHost, splitOnly),
		formular.TextField("downloadPath", "Download HTTP path", c.stream.DownloadPath, splitOnly),
		formular.TextField("downloadALPN", "Download ALPN", c.stream.DownloadALPN, splitOnly, formular.AllowedValues("", "http/1.1", "h2", "h3")),
		downloadLayout,
	}
	if !c.server {
		xhttpOnly := formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp"))
		tlsOnly := formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.FieldNotEquals("downloadSecurity", "tls")))
		realityOnly := formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.FieldNotEquals("downloadSecurity", "reality")))
		secureOnly := formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.FieldEquals("downloadSecurity", ""), formular.FieldEquals("downloadSecurity", "none")))
		policy := n.policySelector(c.downloadTLSConfig)
		policy.ID, policy.Label = "downloadTLSConfig", "Download TLS policy"
		tlsOnly(&policy)
		ech := formular.TextField("downloadECHConfigList", "Download ECH config list", c.downloadECHConfigList,
			formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.AllStateConditions(
				formular.FieldNotEquals("downloadSecurity", "tls"), formular.FieldEmpty("downloadECHConfigList")))))
		ech.Help = "Leave empty to use the upload ECH setting. Enter a base64 ECHConfigList, bootstrap-dns, or a resolver URL for the download TLS endpoint."
		interval := formular.TextField("scMinPostsIntervalMs", "Minimum POST interval (ms)", postLimit(c.stream.MinPostIntervalMS, c.stream.PostIntervalMSRange).String(), packetOnly)
		interval.Help = "Enter a time or a range, such as 5-15. Bounds are 0–60000 ms. A single zero selects the 30 ms default."
		advanced = append(advanced,
			interval,
			menuHeading("downloadHeading", "XHTTP download", formular.VisibleWhen(formular.NotStateCondition(splitInactive))),
			formular.TextField("downloadAddress", "Download address", c.downloadAddress, splitOnly),
			formular.TextField("downloadSecurity", "Download security (empty inherits upload)", c.downloadSecurity, splitOnly, formular.AllowedValues("", "none", "tls", "reality")),
			formular.TextField("downloadServerName", "Download server name", c.downloadServerName, secureOnly),
			policy,
			formular.TextField("downloadTLSFingerprint", "Download TLS client fingerprint", c.downloadTLSFingerprint, tlsOnly),
			ech,
			formular.TextField("downloadCertPins", "Download certificate SHA-256 fingerprints", c.downloadCertPins, tlsOnly),
			formular.TextField("downloadVerifyNames", "Download certificate verification names", c.downloadVerifyNames, tlsOnly),
			formular.TextField("downloadPublicKey", "Download REALITY public key", c.downloadPublicKey, realityOnly),
			formular.TextField("downloadMldsa65Verify", "Download ML-DSA-65 verification key", c.downloadVerifyKey, realityOnly),
			formular.TextField("downloadShortID", "Download REALITY short ID", c.downloadShortID, realityOnly),
			formular.TextField("downloadFingerprint", "Download REALITY fingerprint", c.downloadFingerprint, realityOnly),
		)
		advanced = append(advanced, download...)
		return basic, append(advanced,
			menuHeading("xhttpPoolHeading", "XHTTP connection reuse", formular.VisibleWhen(formular.FieldEquals("network", "xhttp"))),
			formular.TextField("maxConcurrency", "Concurrent XHTTP sessions per connection", c.stream.Xmux.Concurrency.String(), xhttpOnly),
			formular.TextField("maxConnections", "XHTTP connection count", c.stream.Xmux.Connections.String(), xhttpOnly),
			formular.TextField("cMaxReuseTimes", "Total sessions per connection", c.stream.Xmux.Reuse.String(), xhttpOnly),
			formular.TextField("hMaxRequestTimes", "HTTP requests per connection", c.stream.Xmux.Requests.String(), xhttpOnly),
			formular.TextField("hMaxReusableSecs", "Connection reuse lifetime (seconds)", c.stream.Xmux.Lifetime.String(), xhttpOnly),
			formular.IntField("hKeepAlivePeriod", "XHTTP keepalive period (seconds)", c.stream.Xmux.KeepAlive, xhttpOnly))
	}
	advanced = append(advanced,
		formular.IntField("scMaxBufferedPosts", "Maximum pending POSTs per session", c.stream.MaxBufferedPosts, packetOnly),
		menuHeading("downloadHeading", "XHTTP download", formular.VisibleWhen(formular.NotStateCondition(splitInactive))),
	)
	return basic, append(advanced, download...)
}
