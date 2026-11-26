package streamtransport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/gofrs/uuid/v5"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2/hpack"
)

// XHTTPLayout controls the HTTP wire format for one XHTTP route.
type XHTTPLayout struct {
	Headers       string     `json:"-"`
	Method        string     `json:"uplinkHTTPMethod,omitempty"`
	Session       string     `json:"sessionIDPlacement,omitempty"`
	SessionKey    string     `json:"sessionIDKey,omitempty"`
	SessionTable  string     `json:"sessionIDTable,omitempty"`
	SessionLength LimitRange `json:"sessionIDLength,omitzero"`
	Sequence      string     `json:"seqPlacement,omitempty"`
	SequenceKey   string     `json:"seqKey,omitempty"`
	Data          string     `json:"uplinkDataPlacement,omitempty"`
	DataKey       string     `json:"uplinkDataKey,omitempty"`
	ChunkSize     LimitRange `json:"uplinkChunkSize,omitzero"`
	Padding       LimitRange `json:"xPaddingBytes,omitzero"`
	PaddingObfs   bool       `json:"xPaddingObfsMode,omitempty"`
	PaddingWhere  string     `json:"xPaddingPlacement,omitempty"`
	PaddingKey    string     `json:"xPaddingKey,omitempty"`
	PaddingHeader string     `json:"xPaddingHeader,omitempty"`
	PaddingMethod string     `json:"xPaddingMethod,omitempty"`
	NoGRPCHeader  bool       `json:"noGRPCHeader,omitempty"`
	NoSSEHeader   bool       `json:"noSSEHeader,omitempty"`
}

// RequiresPacketUp reports whether the upload layout needs packet-up mode.
func (x XHTTPLayout) RequiresPacketUp() bool {
	return strings.EqualFold(x.Method, http.MethodGet) || x.Data == "header" || x.Data == "cookie"
}

func (x XHTTPLayout) defaults() XHTTPLayout {
	x.Method = strings.ToUpper(x.Method)
	if x.Method == "" {
		x.Method = http.MethodPost
	}
	if x.Session == "" {
		x.Session = "path"
	}
	if x.Sequence == "" {
		x.Sequence = "path"
	}
	if x.SessionKey == "" {
		x.SessionKey = "x_session"
		if x.Session == "header" {
			x.SessionKey = "X-Session"
		}
	}
	if x.SequenceKey == "" {
		x.SequenceKey = "x_seq"
		if x.Sequence == "header" {
			x.SequenceKey = "X-Seq"
		}
	}
	if x.Data == "" {
		x.Data = "auto"
	}
	if x.DataKey == "" {
		x.DataKey = "X-Data"
		if x.Data == "cookie" {
			x.DataKey = "x_data"
		}
	}
	if x.ChunkSize == (LimitRange{}) {
		if x.Data == "cookie" {
			x.ChunkSize = LimitRange{2048, 3072}
		} else {
			x.ChunkSize = LimitRange{3000, 4000}
		}
	} else {
		x.ChunkSize = LimitRange{max(64, x.ChunkSize.Min), max(64, x.ChunkSize.Max)}
	}
	if x.Padding == (LimitRange{}) {
		x.Padding = LimitRange{100, 1000}
	}
	if x.PaddingWhere == "" {
		x.PaddingWhere = "queryInHeader"
	}
	if x.PaddingKey == "" {
		x.PaddingKey = "x_padding"
	}
	if x.PaddingHeader == "" {
		x.PaddingHeader = "X-Padding"
	}
	if x.PaddingMethod == "" {
		x.PaddingMethod = "repeat-x"
	}
	switch x.SessionTable {
	case "ALPHABET":
		x.SessionTable = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	case "Alphabet":
		x.SessionTable = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	case "BASE36":
		x.SessionTable = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	case "Base62":
		x.SessionTable = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	case "HEX":
		x.SessionTable = "0123456789ABCDEF"
	case "alphabet":
		x.SessionTable = "abcdefghijklmnopqrstuvwxyz"
	case "base36":
		x.SessionTable = "0123456789abcdefghijklmnopqrstuvwxyz"
	case "hex":
		x.SessionTable = "0123456789abcdef"
	case "number":
		x.SessionTable = "0123456789"
	}
	return x
}

func (x XHTTPLayout) validate(endpoint *url.URL, mode string, http1 bool) error {
	headers, err := XHTTPHeaders(x.Headers)
	if err != nil {
		return err
	}
	if x.Padding != (LimitRange{}) && (x.Padding.Min < 1 || x.Padding.Min > x.Padding.Max || x.Padding.Max > 16384) {
		return errors.New("XHTTP padding must be between 1 and 16384 bytes")
	}
	if x.ChunkSize.Min < 0 || x.ChunkSize.Min > x.ChunkSize.Max || x.ChunkSize.Max > 16384 {
		return errors.New("invalid XHTTP uplink chunk size")
	}
	x = x.defaults()
	if !httpguts.ValidHeaderFieldName(x.Method) || x.Method == http.MethodConnect || x.Method == http.MethodHead {
		return errors.New("invalid XHTTP uplink method")
	}
	if mode != "" && mode != "packet-up" && x.RequiresPacketUp() {
		return errors.New("XHTTP GET and header or cookie uploads require packet-up")
	}
	if x.Data != "auto" && x.Data != "body" && x.Data != "header" && x.Data != "cookie" {
		return errors.New("invalid XHTTP upload data placement")
	}
	if !httpguts.ValidHeaderFieldName(x.DataKey) {
		return errors.New("invalid XHTTP upload data key")
	}
	if x.SessionTable != "" {
		if !validSessionID(x.SessionTable) || x.SessionLength.Min < 1 || x.SessionLength.Max < x.SessionLength.Min || x.SessionLength.Max > 256 {
			return errors.New("XHTTP session table requires URL-safe characters and a length between 1 and 256")
		}
		if !x.hasEnoughSessionIDs() {
			return errors.New("XHTTP session table and length must permit at least 2^31 distinct IDs")
		}
	}
	if x.PaddingMethod != "repeat-x" && x.PaddingMethod != "tokenish" {
		return errors.New("invalid XHTTP padding method")
	}
	if x.PaddingWhere != "queryInHeader" && x.PaddingWhere != "query" && x.PaddingWhere != "header" && x.PaddingWhere != "cookie" {
		return errors.New("invalid XHTTP padding placement")
	}
	if (x.PaddingWhere == "header" || x.PaddingWhere == "queryInHeader") && !validXHTTPHeader(x.PaddingHeader) ||
		!httpguts.ValidHeaderFieldName(x.PaddingKey) {
		return errors.New("invalid XHTTP padding key or header")
	}
	keys := make(map[xhttpField]bool)
	configured := &http.Request{Header: headers}
	padding := x.requestPaddingField()
	query, queryErr := url.ParseQuery(endpoint.RawQuery)
	for _, field := range []xhttpField{
		{x.Session, x.SessionKey}, {x.Sequence, x.SequenceKey}, padding,
	} {
		placement, key := field.placement, field.key
		switch placement {
		case "path":
			continue
		case "header", "queryInHeader":
			placement, key = "header", http.CanonicalHeaderKey(key)
			if !validXHTTPHeader(key) || !http1 && invalidMultiplexedHeader(key, "") {
				return errors.New("invalid XHTTP metadata header")
			}
		case "query", "cookie":
			if !httpguts.ValidHeaderFieldName(key) {
				return errors.New("invalid XHTTP metadata key")
			}
			if placement == "query" && queryErr != nil {
				return errors.New("invalid HTTP query for XHTTP query placement")
			}
		default:
			return errors.New("invalid XHTTP metadata placement")
		}
		pair := xhttpField{placement, key}
		if keys[pair] || placement == "query" && query.Has(key) || x.isDataField(placement, key) {
			return errors.New("XHTTP metadata conflicts with another request field")
		}
		if placement == "header" && field != padding && len(headers.Values(key)) != 0 {
			return errors.New("XHTTP metadata conflicts with a configured header")
		}
		if placement == "cookie" {
			if _, err := configured.Cookie(key); err == nil {
				return errors.New("XHTTP metadata conflicts with a configured cookie")
			}
		}
		keys[pair] = true
	}
	for key, values := range headers {
		if !http1 && invalidMultiplexedHeader(key, values[0]) {
			return fmt.Errorf("invalid HTTP/2 or HTTP/3 request header %s", key)
		}
		if x.isDataField("header", key) {
			return errors.New("XHTTP upload data conflicts with a configured header")
		}
	}
	for _, cookie := range configured.Cookies() {
		if x.isDataField("cookie", cookie.Name) {
			return errors.New("XHTTP upload data conflicts with a configured cookie")
		}
	}
	return nil
}

func validXHTTPHeader(key string) bool {
	return httpguts.ValidHeaderFieldName(key) && !reservedHeader(key) &&
		!strings.EqualFold(key, "Cookie") && !strings.EqualFold(key, "Content-Type")
}

func validSessionID(id string) bool {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	return len(id) > 0 && len(id) <= 256 && strings.Trim(id, alphabet) == ""
}

func (x XHTTPLayout) hasEnoughSessionIDs() bool {
	const minimum = 1 << 31 // Xray requires this many possible IDs.
	var seen [128]bool
	var alphabetSize uint64
	for i := range len(x.SessionTable) {
		ch := x.SessionTable[i]
		if !seen[ch] {
			seen[ch] = true
			alphabetSize++
		}
	}
	// Cap each term at the threshold so longer lengths cannot overflow.
	var total uint64
	term := uint64(1)
	for n := 1; n <= x.SessionLength.Max; n++ {
		term = min(term*alphabetSize, minimum)
		if n >= x.SessionLength.Min {
			total += term
			if total >= minimum {
				return true
			}
		}
	}
	return false
}

func (x XHTTPLayout) newSessionID() (string, error) {
	if x.SessionTable != "" {
		return randomXHTTPString(x.SessionTable, x.SessionLength.pick()), nil
	}
	id, err := uuid.NewV4()
	return id.String(), err
}

func randomXHTTPString(alphabet string, n int) string {
	value := make([]byte, n)
	for i := range value {
		value[i] = alphabet[rand.IntN(len(alphabet))]
	}
	return string(value)
}

type xhttpField struct{ placement, key string }

func (x XHTTPLayout) requestPaddingField() xhttpField {
	if !x.PaddingObfs {
		return xhttpField{"queryInHeader", "Referer"}
	}
	if x.PaddingWhere == "header" || x.PaddingWhere == "queryInHeader" {
		return xhttpField{x.PaddingWhere, x.PaddingHeader}
	}
	return xhttpField{x.PaddingWhere, x.PaddingKey}
}

func (x XHTTPLayout) paddingValue(tokenish bool) string {
	n := x.Padding.pick()
	if !tokenish {
		return strings.Repeat("X", n)
	}
	value := randomXHTTPString("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", (n*5+3)/4)
	length := int(hpack.HuffmanEncodeLength(value))
	if length <= n {
		return value + strings.Repeat("X", n-length)
	}
	// Each base62 character takes at most eight bits. The first prefix
	// that reaches n encoded bytes therefore has exactly that length.
	return value[:sort.Search(len(value), func(i int) bool {
		return int(hpack.HuffmanEncodeLength(value[:i+1])) >= n
	})+1]
}

func addXHTTPField(r *http.Request, f xhttpField, value string) {
	if value == "" {
		return
	}
	switch f.placement {
	case "path":
		if !strings.HasSuffix(r.URL.EscapedPath(), "/") {
			appendPath(r.URL, "/")
		}
		appendPath(r.URL, value)
	case "query":
		q := r.URL.Query()
		q.Set(f.key, value)
		r.URL.RawQuery = q.Encode()
	case "header", "queryInHeader":
		r.Header.Set(f.key, value)
	case "cookie":
		r.AddCookie(&http.Cookie{Name: f.key, Value: value})
	}
}

func (p Profile) xhttpRequest(ctx context.Context, method string, endpoint *url.URL, id, seq string, body io.Reader, data []byte) *http.Request {
	x := p.XHTTP.defaults()
	inHeaders := seq != "" && (x.Data == "header" || x.Data == "cookie")
	if seq != "" && !inHeaders {
		body = bytes.NewReader(bytes.Clone(data))
	}
	req, _ := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	req.Header, _ = XHTTPHeaders(x.Headers)
	padding := x.paddingValue(x.PaddingObfs && x.PaddingMethod == "tokenish")
	field := x.requestPaddingField()
	if field.placement == "queryInHeader" {
		u := *req.URL
		key := x.PaddingKey
		if !x.PaddingObfs {
			key = "x_padding"
		}
		u.RawQuery = url.Values{key: {padding}}.Encode()
		padding = u.String()
	}
	addXHTTPField(req, field, padding)
	addXHTTPField(req, xhttpField{x.Session, x.SessionKey}, id)
	addXHTTPField(req, xhttpField{x.Sequence, x.SequenceKey}, seq)
	if body != nil && seq == "" {
		// On HTTP/1.1, Connection: close lets net/http peers flush a
		// response without draining the open upload to reuse the carrier.
		req.Close = p.HTTP1
		if !x.NoGRPCHeader {
			req.Header.Set("Content-Type", "application/grpc")
		}
	}
	if inHeaders {
		encoded := base64.RawURLEncoding.EncodeToString(data)
		for i := 0; len(encoded) > 0; i++ {
			n := min(x.ChunkSize.pick(), len(encoded))
			addXHTTPField(req, x.dataField(x.Data, i), encoded[:n])
			encoded = encoded[n:]
		}
	}
	return req
}

func xhttpFieldValue(r *http.Request, f xhttpField) string {
	switch f.placement {
	case "query":
		return r.URL.Query().Get(f.key)
	case "header", "queryInHeader":
		return r.Header.Get(f.key)
	case "cookie":
		if c, err := r.Cookie(f.key); err == nil {
			return c.Value
		}
	}
	return ""
}

func (x XHTTPLayout) validPadding(r *http.Request) bool {
	field := x.requestPaddingField()
	value := xhttpFieldValue(r, field)
	if field.placement == "queryInHeader" {
		key := x.PaddingKey
		if !x.PaddingObfs {
			key = "x_padding"
		}
		if value == "" && !x.PaddingObfs {
			value = r.URL.Query().Get(key)
		} else {
			u, err := url.Parse(value)
			if err != nil {
				return false
			}
			value = u.Query().Get(key)
		}
	}
	if value == "" {
		return false
	}
	n := len(value)
	if x.PaddingMethod == "tokenish" {
		n = int(hpack.HuffmanEncodeLength(value))
		return n >= x.Padding.Min-2 && n <= x.Padding.Max+2
	}
	return n >= x.Padding.Min && n <= x.Padding.Max
}

func (x XHTTPLayout) writePadding(w http.ResponseWriter) {
	if !x.PaddingObfs {
		w.Header().Set("X-Padding", x.paddingValue(false))
		return
	}
	value := x.paddingValue(x.PaddingMethod == "tokenish")
	switch x.PaddingWhere {
	case "header":
		w.Header().Set(x.PaddingHeader, value)
	case "queryInHeader":
		w.Header().Set(x.PaddingHeader, "?"+url.Values{x.PaddingKey: {value}}.Encode())
	case "cookie":
		http.SetCookie(w, &http.Cookie{Name: x.PaddingKey, Value: value, Path: "/"})
	}
}

func (x XHTTPLayout) dataPrefix(placement string) string {
	if placement == "cookie" {
		return x.DataKey + "_"
	}
	return x.DataKey + "-"
}

func (x XHTTPLayout) dataField(placement string, i int) xhttpField {
	return xhttpField{placement, x.dataPrefix(placement) + strconv.Itoa(i)}
}

func (x XHTTPLayout) isDataField(placement, key string) bool {
	if (placement != "header" && placement != "cookie") || (x.Data != "auto" && x.Data != placement) {
		return false
	}
	prefix := x.dataPrefix(placement)
	if placement == "header" {
		prefix, key = strings.ToLower(prefix), strings.ToLower(key)
	}
	suffix, ok := strings.CutPrefix(key, prefix)
	_, err := strconv.ParseUint(suffix, 10, 64)
	return ok && err == nil
}

// Collect the numbered fields before joining them. HTTP field order is
// unspecified, and a missing or repeated field makes the packet ambiguous.
func (x XHTTPLayout) packetChunks(r *http.Request, placement string) (map[string]string, bool) {
	chunks := make(map[string]string)
	if placement == "cookie" {
		for _, c := range r.Cookies() {
			if x.isDataField(placement, c.Name) {
				if _, exists := chunks[c.Name]; exists {
					return nil, false
				}
				chunks[c.Name] = c.Value
			}
		}
	} else {
		for key, values := range r.Header {
			if x.isDataField(placement, key) {
				if len(values) != 1 {
					return nil, false
				}
				chunks[key] = values[0]
			}
		}
	}
	return chunks, true
}

func (p Profile) packetPayload(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	x := p.XHTTP.defaults()
	var data []byte
	for _, placement := range []string{"header", "cookie"} {
		if x.Data != "auto" && x.Data != placement {
			continue
		}
		chunks, ok := x.packetChunks(r, placement)
		if !ok {
			return nil, http.StatusBadRequest
		}
		var encoded strings.Builder
		for i := range len(chunks) {
			key := x.dataField(placement, i).key
			if placement == "header" {
				key = http.CanonicalHeaderKey(key)
			}
			chunk := chunks[key]
			if chunk == "" {
				return nil, http.StatusBadRequest
			}
			if encoded.Len()+len(chunk) > base64.RawURLEncoding.EncodedLen(p.postSize()-len(data)) {
				return nil, http.StatusRequestEntityTooLarge
			}
			encoded.WriteString(chunk)
		}
		part, err := base64.RawURLEncoding.DecodeString(encoded.String())
		if err != nil {
			return nil, http.StatusBadRequest
		}
		data = append(data, part...)
	}
	if x.Data == "auto" || x.Data == "body" {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(p.postSize()-len(data))))
		if err != nil {
			return nil, http.StatusRequestEntityTooLarge
		}
		data = append(data, body...)
	} else {
		if r.ContentLength > 0 || len(data) == 0 {
			return nil, http.StatusBadRequest
		}
		// HTTP/3 can omit Content-Length on a bodyless upload.
		if r.ContentLength < 0 {
			var b [1]byte
			if _, err := io.ReadFull(r.Body, b[:]); err != io.EOF {
				return nil, http.StatusBadRequest
			}
		}
	}
	return data, http.StatusOK
}

func (x XHTTPLayout) matchRequest(r *http.Request, endpoint *url.URL, id, seq *string) bool {
	host := r.Host
	if endpoint.Port() == "" {
		host = strings.TrimSuffix(host, ":")
	}
	if !strings.EqualFold(host, endpoint.Host) {
		return false
	}
	suffix, ok := strings.CutPrefix(r.URL.EscapedPath(), endpoint.EscapedPath())
	if !ok {
		return false
	}
	if suffix != "" && (!strings.HasSuffix(endpoint.EscapedPath(), "/") || strings.HasSuffix(suffix, "/")) {
		return false
	}
	session := xhttpField{x.Session, x.SessionKey}
	sequence := xhttpField{x.Sequence, x.SequenceKey}
	for _, item := range []struct {
		f xhttpField
		v *string
	}{{session, id}, {sequence, seq}} {
		if item.f.placement == "path" {
			*item.v, suffix, _ = strings.Cut(suffix, "/")
		} else {
			*item.v = xhttpFieldValue(r, item.f)
		}
	}
	if suffix != "" || *id != "" && !validSessionID(*id) {
		return false
	}
	// Compare the configured query after removing the fields added by XHTTP.
	if endpoint.RawQuery != "" || endpoint.ForceQuery {
		q, err := url.ParseQuery(r.URL.RawQuery)
		expected, expectedErr := url.ParseQuery(endpoint.RawQuery)
		hasProtocolQuery := false
		for _, f := range []xhttpField{session, sequence, x.requestPaddingField()} {
			if f.placement == "query" && q.Has(f.key) {
				hasProtocolQuery = true
				q.Del(f.key)
			}
		}
		if !x.PaddingObfs && r.Header.Get("Referer") == "" && !expected.Has("x_padding") {
			hasProtocolQuery = hasProtocolQuery || q.Has("x_padding")
			q.Del("x_padding")
		}
		if hasProtocolQuery {
			return err == nil && expectedErr == nil && q.Encode() == expected.Encode()
		}
		return matchesQuery(endpoint, r.URL)
	}
	return true
}

// XHTTPHeaders parses the configured request header lines.
func XHTTPHeaders(lines string) (http.Header, error) {
	h, err := (Profile{Network: "xhttp", Headers: lines}).requestHeaders()
	if err != nil {
		return nil, err
	}
	for key, values := range h {
		if len(values) != 1 {
			return nil, fmt.Errorf("specify XHTTP request header %s only once", key)
		}
	}
	return h, nil
}
