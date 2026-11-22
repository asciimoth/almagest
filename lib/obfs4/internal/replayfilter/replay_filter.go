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

// Package replayfilter records accepted obfs4 handshake MACs for the hours
// in which a server can still accept them.
package replayfilter

import "sync"

const maxFilterSize = 100 * 1024

type ReplayFilter struct {
	mu         sync.Mutex
	latestHour int64
	byHour     map[int64]map[[16]byte]struct{}
}

// Accept records mac once for its authenticated epoch. Both hour arguments
// come from the same handshake check. Keep the newest observed server hour so
// a clock correction cannot reopen a window whose records have expired.
func (f *ReplayFilter) Accept(serverHour, epoch int64, mac [16]byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.byHour == nil {
		f.byHour = make(map[int64]map[[16]byte]struct{})
		f.latestHour = serverHour
	}
	f.latestHour = max(f.latestHour, serverHour)
	size := 0
	for hour, entries := range f.byHour {
		if hour < f.latestHour-1 {
			delete(f.byHour, hour)
		} else {
			size += len(entries)
		}
	}
	if epoch < f.latestHour-1 || epoch > serverHour+1 || size >= maxFilterSize {
		return false
	}
	entries := f.byHour[epoch]
	if _, exists := entries[mac]; exists {
		return false
	}
	if entries == nil {
		entries = make(map[[16]byte]struct{})
		f.byHour[epoch] = entries
	}
	entries[mac] = struct{}{}
	return true
}
