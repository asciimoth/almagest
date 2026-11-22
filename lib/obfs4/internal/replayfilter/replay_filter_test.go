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

package replayfilter

import (
	"encoding/binary"
	"testing"
)

func TestReplayWindow(t *testing.T) {
	var f ReplayFilter
	for _, epoch := range []int64{9, 10, 11} {
		var mac [16]byte
		mac[0] = byte(epoch)
		if !f.Accept(10, epoch, mac) || f.Accept(10, epoch, mac) {
			t.Fatal("expected one acceptance for epoch", epoch)
		}
	}
	if f.Accept(10, 8, [16]byte{}) || f.Accept(10, 12, [16]byte{}) {
		t.Fatal("accepted an epoch outside the window")
	}
	if !f.Accept(12, 12, [16]byte{}) || f.Accept(12, 11, [16]byte{11}) {
		t.Fatal("advancing the clock lost a live record")
	}
	if f.Accept(10, 9, [16]byte{9}) {
		t.Fatal("clock rollback reopened an expired epoch")
	}
}

func TestConcurrentHandshakesShareFilter(t *testing.T) {
	var f ReplayFilter
	const count = 64
	start := make(chan struct{})
	accepted := make(chan bool, count)
	for range count {
		go func() {
			<-start
			accepted <- f.Accept(10, 10, [16]byte{})
		}()
	}
	close(start)
	n := 0
	for range count {
		if <-accepted {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("accepted %d copies of the same handshake", n)
	}
}

func TestFullFilterRetainsLiveEntries(t *testing.T) {
	var f ReplayFilter
	var mac [16]byte
	for i := range uint64(maxFilterSize) {
		binary.BigEndian.PutUint64(mac[:], i)
		if !f.Accept(10, 10, mac) {
			t.Fatal("rejected before capacity")
		}
	}
	binary.BigEndian.PutUint64(mac[:], maxFilterSize)
	if f.Accept(11, 11, mac) || f.Accept(11, 10, [16]byte{}) {
		t.Fatal("accepted at capacity")
	}
	if !f.Accept(12, 12, mac) {
		t.Fatal("did not free capacity when entries expired")
	}
}
