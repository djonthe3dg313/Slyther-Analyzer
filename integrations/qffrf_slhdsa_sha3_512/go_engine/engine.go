package main

import (
	"encoding/hex"
	"fmt"
	"sync"

	"golang.org/x/crypto/sha3"
)

const DomainCtx = "QFFRF_V2_SLHDSA_SHA3_512"

type Sha3Engine struct {
	mu  sync.Mutex
	tip [64]byte
	seq uint64
}

func (e *Sha3Engine) HashAndChain(payload []byte) [64]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	h := sha3.New512()
	_, _ = h.Write([]byte(DomainCtx))
	_, _ = h.Write(e.tip[:])
	_, _ = h.Write(payload)
	var out [64]byte
	copy(out[:], h.Sum(nil))
	e.tip = out
	e.seq++
	return out
}

func main() {
	eng := &Sha3Engine{}
	d := eng.HashAndChain([]byte("QFFRF-SLHDSA-SHA3-512-GENESIS"))
	fmt.Printf("[SLH-DSA + SHA3-512] seq=%d tip=%s\n", eng.seq, hex.EncodeToString(d[:16]))
}
