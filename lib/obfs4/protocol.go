/*
 * Copyright (c) 2014, Yawning Angel <yawning at schwanenlied dot me>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 *  * Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

// Adapted from Tor Lyrebird 0.10.0. The node supplies its secrets and network connections.
package obfs4

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math/rand"
	"net"
	"time"

	"github.com/asciimoth/almagest/lib/obfs4/internal/drbg"
	"github.com/asciimoth/almagest/lib/obfs4/internal/framing"
	"github.com/asciimoth/almagest/lib/obfs4/internal/ntor"
	"github.com/asciimoth/almagest/lib/obfs4/internal/probdist"
	"github.com/asciimoth/almagest/lib/obfs4/internal/replayfilter"
)

const (
	seedLength             = drbg.SeedLength
	headerLength           = framing.FrameOverhead + packetOverhead
	clientHandshakeTimeout = 60 * time.Second
	serverHandshakeTimeout = 30 * time.Second

	maxIATDelay   = 100
	maxCloseDelay = 60
)

const (
	iatNone = iota
	iatEnabled
	iatParanoid
)

// The replay filter is shared by all connections for this bridge.
type bridgeServer struct {
	certificate  string
	nodeID       *ntor.NodeID
	identityKey  *ntor.Keypair
	lenSeed      *drbg.Seed
	iatSeed      *drbg.Seed
	iatMode      int
	replayFilter *replayfilter.ReplayFilter

	closeDelay int
}

func newBridgeServer(id identity, iat int, filter *replayfilter.ReplayFilter) (*bridgeServer, error) {
	nodeID, err := ntor.NodeIDFromHex(id.NodeID)
	if err != nil {
		return nil, err
	}
	key, err := ntor.KeypairFromHex(id.PrivateKey)
	if err != nil {
		return nil, err
	}
	seed, err := drbg.SeedFromHex(id.Seed)
	if err != nil {
		return nil, err
	}
	if filter == nil {
		filter = new(replayfilter.ReplayFilter)
	}
	source, err := drbg.NewHashDrbg(seed)
	if err != nil {
		return nil, err
	}
	rawCert := append(nodeID.Bytes()[:], key.Public().Bytes()[:]...)
	srv := &bridgeServer{
		nodeID:       nodeID,
		identityKey:  key,
		lenSeed:      seed,
		iatMode:      iat,
		replayFilter: filter,
		certificate:  base64.RawStdEncoding.EncodeToString(rawCert),
		closeDelay:   rand.New(source).Intn(maxCloseDelay),
	}
	if iat != iatNone {
		digest := sha256.Sum256(seed.Bytes()[:])
		srv.iatSeed, err = drbg.SeedFromBytes(digest[:])
	}
	return srv, err
}

type bridgeClient struct {
	nodeID    *ntor.NodeID
	publicKey *ntor.PublicKey
	iatMode   int
}

func (sf *bridgeServer) wrapConn(conn *serverSocket) (net.Conn, error) {
	// Generate the session keypair *before* consuming data from the peer, to
	// attempt to mask the rejection sampling due to use of Elligator2.  This
	// might be futile, but the timing differential isn't very large on modern
	// hardware, and there are far easier statistical attacks that can be
	// mounted as a distinguisher.
	sessionKey, err := ntor.NewKeypair(true)
	if err != nil {
		return nil, err
	}

	lenDist := probdist.New(sf.lenSeed, 0, framing.MaximumSegmentLength)
	var iatDist *probdist.WeightedDist
	if sf.iatSeed != nil {
		iatDist = probdist.New(sf.iatSeed, 0, maxIATDelay)
	}

	c := &obfs4Conn{Conn: conn, isServer: true, lenDist: lenDist, iatDist: iatDist, iatMode: sf.iatMode}

	deadline := time.Now().Add(serverHandshakeTimeout)
	if err := conn.setHandshakeDeadline(deadline); err != nil {
		return nil, err
	}
	if err = c.serverHandshake(sf, sessionKey); err != nil {
		// Drain until the delayed close or the service read deadline.
		if conn.setHandshakeDeadline(deadline.Add(time.Duration(sf.closeDelay)*time.Second)) == nil {
			_, _ = io.Copy(io.Discard, conn)
		}
		return nil, err
	}

	if err := conn.setHandshakeDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return c, nil
}

type obfs4Conn struct {
	net.Conn

	isServer bool

	lenDist *probdist.WeightedDist
	iatDist *probdist.WeightedDist
	iatMode int

	receiveBuffer        bytes.Buffer
	receiveDecodedBuffer bytes.Buffer
	readBuffer           [consumeReadSize]byte

	encoder   *framing.Encoder
	decoder   *framing.Decoder
	readErr   error
	decodeErr error
}

func (client *bridgeClient) wrapConn(conn net.Conn, sessionKey *ntor.Keypair) (c *obfs4Conn, err error) {
	// Generate the initial protocol polymorphism distribution(s).
	var seed *drbg.Seed
	if seed, err = drbg.NewSeed(); err != nil {
		return
	}
	lenDist := probdist.New(seed, 0, framing.MaximumSegmentLength)
	var iatDist *probdist.WeightedDist
	if client.iatMode != iatNone {
		var iatSeed *drbg.Seed
		iatSeedSrc := sha256.Sum256(seed.Bytes()[:])
		if iatSeed, err = drbg.SeedFromBytes(iatSeedSrc[:]); err != nil {
			return
		}
		iatDist = probdist.New(iatSeed, 0, maxIATDelay)
	}

	// Allocate the client structure.
	c = &obfs4Conn{Conn: conn, isServer: false, lenDist: lenDist, iatDist: iatDist, iatMode: client.iatMode}

	// Start the handshake timeout.
	deadline := time.Now().Add(clientHandshakeTimeout)
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if err = c.clientHandshake(client.nodeID, client.publicKey, sessionKey); err != nil {
		return nil, err
	}

	// Stop the handshake timeout.
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}

	return
}

func (conn *obfs4Conn) clientHandshake(nodeID *ntor.NodeID, peerIdentityKey *ntor.PublicKey, sessionKey *ntor.Keypair) error {
	// Generate and send the client handshake.
	hs := newClientHandshake(nodeID, peerIdentityKey, sessionKey)
	blob, err := hs.generateHandshake()
	if err != nil {
		return err
	}
	if err = writeFrameBytes(conn.Conn, blob); err != nil {
		return err
	}

	// Consume the server handshake.
	var hsBuf [maxHandshakeLength]byte
	for {
		n, readErr := conn.Conn.Read(hsBuf[:])
		conn.receiveBuffer.Write(hsBuf[:n])

		n, seed, err := hs.parseServerHandshake(conn.receiveBuffer.Bytes())
		if err == errMarkNotFoundYet {
			if readErr != nil {
				return readErr
			}
			continue
		} else if err != nil {
			return err
		}
		conn.readErr = readErr
		_ = conn.receiveBuffer.Next(n)

		// Use the derived key material to initialize the link crypto.
		okm := ntor.Kdf(seed, framing.KeyLength*2)
		conn.encoder = framing.NewEncoder(okm[:framing.KeyLength])
		conn.decoder = framing.NewDecoder(okm[framing.KeyLength:])

		return nil
	}
}

func (conn *obfs4Conn) serverHandshake(sf *bridgeServer, sessionKey *ntor.Keypair) error {
	// Generate the server handshake.
	hs := newServerHandshake(sf.nodeID, sf.identityKey, sessionKey)

	// Consume the client handshake.
	var hsBuf [maxHandshakeLength]byte
	for {
		n, readErr := conn.Conn.Read(hsBuf[:])
		conn.receiveBuffer.Write(hsBuf[:n])

		seed, err := hs.parseClientHandshake(sf.replayFilter, conn.receiveBuffer.Bytes())
		if err == errMarkNotFoundYet {
			if readErr != nil {
				return readErr
			}
			continue
		} else if err != nil {
			return err
		}
		conn.readErr = readErr
		conn.receiveBuffer.Reset()

		// Use the derived key material to initialize the link crypto.
		okm := ntor.Kdf(seed, framing.KeyLength*2)
		conn.encoder = framing.NewEncoder(okm[framing.KeyLength:])
		conn.decoder = framing.NewDecoder(okm[:framing.KeyLength])

		break
	}

	// Since the current and only implementation always sends a PRNG seed for
	// the length obfuscation, this makes the amount of data received from the
	// server inconsistent with the length sent from the client.
	//
	// Rebalance this by tweaking the client minimum padding/server maximum
	// padding, and sending the PRNG seed unpadded (As in, treat the PRNG seed
	// as part of the server response).  See inlineSeedFrameLength in
	// handshake_ntor.go.

	// Generate/send the response.
	blob, err := hs.generateHandshake()
	if err != nil {
		return err
	}
	var frameBuf bytes.Buffer
	if _, err = frameBuf.Write(blob); err != nil {
		return err
	}

	// Send the PRNG seed as the first packet.
	if err := conn.makePacket(&frameBuf, packetTypePrngSeed, sf.lenSeed.Bytes()[:], 0); err != nil {
		return err
	}
	return writeFrameBytes(conn.Conn, frameBuf.Bytes())
}

func (conn *obfs4Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for conn.receiveDecodedBuffer.Len() == 0 {
		if conn.decodeErr != nil {
			return 0, conn.decodeErr
		}
		if err := conn.decodePackets(); err != nil && err != framing.ErrAgain {
			conn.decodeErr = err
			_ = conn.Close()
			continue
		}
		if conn.receiveDecodedBuffer.Len() > 0 {
			break
		}
		if conn.readErr != nil {
			err := conn.readErr
			if errors.Is(err, io.EOF) && !conn.decoder.AtFrameBoundary(&conn.receiveBuffer) {
				conn.decodeErr = io.ErrUnexpectedEOF
				_ = conn.Close()
				return 0, conn.decodeErr
			}
			conn.readErr = nil
			return 0, err
		}
		n, err := conn.Conn.Read(conn.readBuffer[:])
		conn.receiveBuffer.Write(conn.readBuffer[:n])
		conn.readErr = err
	}
	return conn.receiveDecodedBuffer.Read(p)
}

func (conn *obfs4Conn) Write(b []byte) (n int, err error) {
	if len(b) == 0 {
		return 0, nil
	}
	var frameBuf bytes.Buffer
	for n < len(b) {
		end := n + min(len(b)-n, maxPacketPayloadLength)
		if err := conn.makePacket(&frameBuf, packetTypePayload, b[n:end], 0); err != nil {
			return 0, err
		}
		n = end
	}

	if conn.iatMode != iatParanoid {
		// For non-paranoid IAT, pad once per burst.  Paranoid IAT handles
		// things differently.
		if err = conn.padBurst(&frameBuf, conn.lenDist.Sample()); err != nil {
			return 0, err
		}
	}

	// Write the pending data onto the network.  Partial writes are fatal,
	// because the frame encoder state is advanced, and the code doesn't keep
	// frameBuf around.  In theory, write timeouts and whatnot could be
	// supported if this wasn't the case, but that complicates the code.
	if conn.iatMode != iatNone {
		var iatFrame [framing.MaximumSegmentLength]byte
		padded := false
		for frameBuf.Len() > 0 {
			iatWrLen := 0

			switch conn.iatMode {
			case iatEnabled:
				// Standard (ScrambleSuit-style) IAT obfuscation optimizes for
				// bulk transport and will write ~MTU sized frames when
				// possible.
				iatWrLen, err = frameBuf.Read(iatFrame[:])

			case iatParanoid:
				// Paranoid IAT obfuscation throws performance out of the
				// window and will sample the length distribution every time a
				// write is scheduled.
				targetLen := conn.lenDist.Sample()
				// A zero modulo the segment length represents one full segment.
				if targetLen == 0 {
					targetLen = framing.MaximumSegmentLength
				}
				if !padded && frameBuf.Len() < targetLen {
					// There's not enough data buffered for the target write,
					// so padding must be inserted.
					if err = conn.padBurst(&frameBuf, targetLen); err != nil {
						return 0, err
					}
					// Drain both padding frames if the gap was too small for
					// one header. Padding the remainder again can loop.
					padded = true
				}
				iatWrLen, err = frameBuf.Read(iatFrame[:targetLen])
			}
			if err != nil {
				return 0, err
			} else if iatWrLen == 0 {
				return 0, io.ErrNoProgress
			}

			// Calculate the delay.  The delay resolution is 100 usec, leading
			// to a maximum delay of 10 msec.
			iatDelta := time.Duration(conn.iatDist.Sample() * 100)

			// Write then sleep.
			err = writeFrameBytes(conn.Conn, iatFrame[:iatWrLen])
			if err != nil {
				return 0, err
			}
			time.Sleep(iatDelta * time.Microsecond)
		}
	} else {
		if err = writeFrameBytes(conn.Conn, frameBuf.Bytes()); err != nil {
			return 0, err
		}
	}

	return
}

func (conn *obfs4Conn) padBurst(burst *bytes.Buffer, toPadTo int) error {
	tailLen := burst.Len() % framing.MaximumSegmentLength

	padLen := 0
	if toPadTo >= tailLen {
		padLen = toPadTo - tailLen
	} else {
		padLen = (framing.MaximumSegmentLength - tailLen) + toPadTo
	}

	if padLen == 0 {
		return nil
	}
	if padLen < headerLength {
		// Add one segment so there is room for two authenticated headers.
		if err := conn.makePacket(burst, packetTypePayload, nil, maxPacketPayloadLength-headerLength); err != nil {
			return err
		}
		padLen += headerLength
	}
	return conn.makePacket(burst, packetTypePayload, nil, uint16(padLen-headerLength))
}
