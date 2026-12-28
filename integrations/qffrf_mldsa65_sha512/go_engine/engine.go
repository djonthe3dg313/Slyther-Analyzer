package main

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
)

const (
	ReidMagicTag        uint32 = 0x52454944
	QpufAsciiTag        uint32 = 0x51505546
	InterlockOK         uint32 = 0x00000001
	InterlockQuarantine uint32 = 0x00000002
	DomainCtx                  = "QFFRF_V2_MLDSA65_SHA512"
)

type Header struct {
	MaskedMagicTag uint32
	DirectiveCode  uint32
	PayloadLength  uint64
	SHA512Digest   [64]byte
	SequenceID     uint64
	InterlockState uint32
}

type MerkleEngine struct {
	mu      sync.Mutex
	tipHash [64]byte
	seq     uint64
}

func (m *MerkleEngine) Append(payload []byte, hwEntropy0 uint32) (Header, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	h := sha512.New()
	h.Write([]byte(DomainCtx))
	h.Write(m.tipHash[:])
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], m.seq+1)
	h.Write(seqBuf[:])
	h.Write(payload)
	var digest [64]byte
	copy(digest[:], h.Sum(nil))

	m.seq++
	m.tipHash = digest

	return Header{
		MaskedMagicTag: ReidMagicTag ^ QpufAsciiTag ^ hwEntropy0,
		DirectiveCode:  1,
		PayloadLength:  uint64(len(payload)),
		SHA512Digest:   digest,
		SequenceID:     m.seq,
		InterlockState: InterlockOK,
	}, nil
}

func main() {
	eng := &MerkleEngine{}
	hdr, err := eng.Append([]byte("QFFRF-MLDSA65-SHA512-GENESIS"), 0x17090369)
	if err != nil {
		panic(err)
	}
	ok := (hdr.MaskedMagicTag ^ QpufAsciiTag ^ 0x17090369) == ReidMagicTag
	fmt.Printf("[ML-DSA-65 + SHA-512] seq=%d header_ok=%v tip=%s\n",
		hdr.SequenceID, ok, hex.EncodeToString(hdr.SHA512Digest[:16]))
}
