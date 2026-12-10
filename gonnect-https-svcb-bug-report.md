# `dns.Unpack` silently drops RDATA from SVCB and HTTPS records

Fixed in
[Gonnect v0.59.0](https://github.com/asciimoth/gonnect/releases/tag/v0.59.0).
The reproduction below confirms the fix.

Gonnect v0.58.0 decodes valid SVCB (type 64) and HTTPS (type 65) records without
returning an error, but leaves `dns.Resource.Data` empty. The record type,
owner, class, and TTL survive. Repacking the decoded message writes a
zero-length RDATA field, so consumers lose the target name and parameters such
as `port`, `alpn`, and `ech`.

## Reproduction

Save this as `main.go` in an empty directory. It requires no DNS server or
network traffic after the Go modules are downloaded.

```go
package main

import (
    "bytes"
    "fmt"

    "github.com/asciimoth/gonnect/dns"
)

func main() {
    // ServiceMode, TargetName ".", port=443.
    rdata := []byte{0, 1, 0, 0, 3, 0, 2, 1, 187}
    for _, rrType := range []uint16{64, 65} { // SVCB, HTTPS
        packet, err := dns.Pack(&dns.Message{
            Response: true,
            Answers: []dns.Resource{{
                Name: "example.test.", Type: rrType, Class: dns.ClassIN,
                TTL: 60, Data: rdata,
            }},
        })
        if err != nil {
            panic(err)
        }
        msg, err := dns.Unpack(packet)
        if err != nil {
            panic(err)
        }
        got := msg.Answers[0].Data
        fmt.Printf("type=%d preserved=%t got=%x want=%x\n",
            rrType, bytes.Equal(got, rdata), got, rdata)
    }
}
```

```sh
export GOWORK=off
go mod init example.test/gonnect-repro
go get github.com/asciimoth/gonnect@v0.58.0
go run -mod=mod .
```

### Expected

Both records round-trip with `preserved=true` and `got=0001000003000201bb`.

### Actual

```text
type=64 preserved=false got= want=0001000003000201bb
type=65 preserved=false got= want=0001000003000201bb
```

Reproduced with Go 1.26.11 on Linux amd64 using both Gonnect's declared
`golang.org/x/net` v0.54.0 and v0.60.0.

## Cause and regression test

`dnsmessage.Parser` decodes these record bodies as `*dnsmessage.SVCBResource`
and `*dnsmessage.HTTPSResource`. Both types reach the default case in Gonnect's
`resourceData` switch and return `nil`. All three DNS resource sections use this
conversion.
[Gonnect decoder](https://github.com/asciimoth/gonnect/blob/v0.58.0/dns/wire.go#L227-L304),
[dnsmessage decoder](https://github.com/golang/net/blob/v0.60.0/dns/dnsmessage/message.go#L2234-L2243).

The v0.59.0 regression test checks that SVCB and HTTPS RDATA survive a wire
round trip in the answer, authority, and additional sections.
[TestWireServiceBindingInteroperability](https://github.com/asciimoth/gonnect/blob/v0.59.0/dns/wire_regression_test.go#L17-L88).

```sh
go get github.com/asciimoth/gonnect@v0.59.0
go run -mod=mod .
```
