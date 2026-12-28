package main

import (
	"crypto/hmac"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sync"

	"golang.org/x/crypto/sha3"
)

const (
	ChainTicker         = "BNB"
	ChainID      uint32 = 0x424E4231
	ReidMagicTag uint32 = 0x52454944
	QpufAsciiTag uint32 = 0x51505546
	InterlockOK  uint32 = 0x00000001
	InterlockQ   uint32 = 0x00000002

	Dims18D          = 18
	Ticks20T         = 20
	Gates31G         = 31
	HalfGates        = 15
	QubitStates256Q  = 256
	LotusPetals      = 16
	SEAnchorDeg      = 315.0
	ChainPhaseOffset = 90.0
	FSharp4Hz        = 369.9944227116344
	Phi              = 1.618033988749895
	DomainSep        = "BLOCH_DESIGNER_BNB_18D_20T_31G_256Q_16PETAL_SE315_V2"
)

var adonisSemitones = [6]int{0, 5, 10, 15, 17, 19}

type BlochLotusPoint struct {
	Tick             uint32
	Petal            uint32
	Plane            uint32
	AzimuthDeg       float64
	AntispinPhaseRad float64
	HarmonicHz       float64
	X, Y, Z          float64
}

type GateScheduleEntry struct {
	GateIndex  uint8
	Direction  uint8
	PetalIdx   uint8
	DimIdx     uint8
	RoundMask  uint8
	BraidOp    uint8
	HarmonicHz float64
}

func ComputeDualLockedTag(hwEntropy0 uint32) uint32 {
	return ReidMagicTag ^ QpufAsciiTag ^ hwEntropy0 ^ ChainID
}

func WithinSplitTimingWindow(deltaNS, halfWinNS int64) bool {
	if halfWinNS < 0 {
		return false
	}
	if deltaNS < 0 {
		deltaNS = -deltaNS
	}
	return deltaNS <= halfWinNS
}

func EvaluateBlochLotusPoint(tick, petal int) BlochLotusPoint {
	tNorm := float64(tick%(Ticks20T+1)) / float64(Ticks20T)
	azimuthDeg := math.Mod(SEAnchorDeg+360.0*tNorm, 360.0)
	thetaRad := (azimuthDeg + ChainPhaseOffset) * math.Pi / 180.0
	plane := uint32(0)
	planeOffset := 0.0
	if petal >= 8 {
		plane = 1
		planeOffset = math.Pi / 16.0
	}
	petalAngle := 2.0 * math.Pi * float64(petal%LotusPetals) / float64(LotusPetals)
	antispinRad := thetaRad - (float64(LotusPetals-1) * thetaRad) + petalAngle + planeOffset
	polarRad := (math.Pi * 0.5) + (math.Pi / 3.0) * math.Sin(8.0*thetaRad+petalAngle)
	x := math.Sin(polarRad) * math.Cos(antispinRad)
	y := math.Sin(polarRad) * math.Sin(antispinRad)
	z := math.Cos(polarRad)
	semi := float64(adonisSemitones[(tick+petal)%len(adonisSemitones)])
	hz := FSharp4Hz * math.Pow(2.0, semi/12.0) * (1.0 + float64(plane)*(Phi-1.0)*0.01)
	return BlochLotusPoint{uint32(tick), uint32(petal % LotusPetals), plane, azimuthDeg, antispinRad, hz, x, y, z}
}

func Build31GSchedule() [Gates31G]GateScheduleEntry {
	var sched [Gates31G]GateScheduleEntry
	for g := 0; g < Gates31G; g++ {
		dir := uint8(0)
		sym := g
		if g == HalfGates {
			dir = 1
		} else if g > HalfGates {
			dir = 2
			sym = (Gates31G - 1) - g
		}
		tick := (g * Ticks20T) / (Gates31G - 1)
		petal := g % LotusPetals
		dim := g % Dims18D
		pt := EvaluateBlochLotusPoint(tick, petal)
		qMix := uint64(pt.HarmonicHz*1000.0) ^
			(bits.RotateLeft64(math.Float64bits(pt.X), 7) ^
				bits.RotateLeft64(math.Float64bits(pt.Y), -5) ^
				math.Float64bits(pt.Z))
		mask := uint8((qMix ^ (qMix >> 8) ^ uint64(ChainID)) & 0xFF)
		sched[g] = GateScheduleEntry{uint8(g), dir, uint8(petal), uint8(dim), mask, uint8((sym + petal) % 4), pt.HarmonicHz}
	}
	return sched
}

func NativeChainHash(data []byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func Sovereign512Hash(msg []byte) [64]byte {
	native32 := NativeChainHash(msg)
	h := sha512.New()
	h.Write([]byte(DomainSep))
	var cid [4]byte
	binary.BigEndian.PutUint32(cid[:], ChainID)
	h.Write(cid[:])
	h.Write(native32[:])
	h.Write(msg)
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

func derive256QStateStream(key64 [64]byte, nonce uint64, hwEntropy0 uint32, blockIdx uint64) [QubitStates256Q]byte {
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte(DomainSep))
	var b4 [4]byte
	var b8 [8]byte
	binary.BigEndian.PutUint32(b4[:], ChainID)
	_, _ = xof.Write(b4[:])
	binary.BigEndian.PutUint32(b4[:], ComputeDualLockedTag(hwEntropy0))
	_, _ = xof.Write(b4[:])
	binary.BigEndian.PutUint64(b8[:], nonce)
	_, _ = xof.Write(b8[:])
	binary.BigEndian.PutUint64(b8[:], blockIdx)
	_, _ = xof.Write(b8[:])
	_, _ = xof.Write(key64[:])
	var out [QubitStates256Q]byte
	_, _ = xof.Read(out[:])
	return out
}

func apply31GLotusTransform(buf []byte, key64 [64]byte, nonce uint64, hwEntropy0 uint32, decrypt bool) {
	sched := Build31GSchedule()
	for offset, blockIdx := 0, uint64(0); offset < len(buf); offset, blockIdx = offset+QubitStates256Q, blockIdx+1 {
		end := offset + QubitStates256Q
		if end > len(buf) {
			end = len(buf)
		}
		chunk := buf[offset:end]
		state256 := derive256QStateStream(key64, nonce, hwEntropy0, blockIdx)
		if !decrypt {
			for g := 0; g < Gates31G; g++ {
				gate := sched[g]
				for i := range chunk {
					k := state256[(i+g*13)&0xFF] ^ gate.RoundMask
					rot := int((gate.PetalIdx+uint8(i))%7) + 1
					chunk[i] = bits.RotateLeft8((chunk[i]^k)+gate.DimIdx, rot)
				}
			}
		} else {
			for g := Gates31G - 1; g >= 0; g-- {
				gate := sched[g]
				for i := range chunk {
					k := state256[(i+g*13)&0xFF] ^ gate.RoundMask
					rot := int((gate.PetalIdx+uint8(i))%7) + 1
					chunk[i] = (bits.RotateLeft8(chunk[i], -rot) - gate.DimIdx) ^ k
				}
			}
		}
	}
}

func computeHMACTag(key64 [64]byte, nonce uint64, hwEntropy0 uint32, ct []byte) [64]byte {
	mac := hmac.New(sha512.New, key64[:])
	mac.Write([]byte(DomainSep))
	var b4 [4]byte
	var b8 [8]byte
	binary.BigEndian.PutUint32(b4[:], ChainID)
	mac.Write(b4[:])
	binary.BigEndian.PutUint32(b4[:], ComputeDualLockedTag(hwEntropy0))
	mac.Write(b4[:])
	binary.BigEndian.PutUint64(b8[:], nonce)
	mac.Write(b8[:])
	mac.Write(ct)
	var out [64]byte
	copy(out[:], mac.Sum(nil))
	return out
}

type BlochMerkleEngine struct {
	mu      sync.Mutex
	tipHash [64]byte
	seq     uint64
	wal     *WalStore
}

func NewBlochMerkleEngine(wal *WalStore) *BlochMerkleEngine {
	return &BlochMerkleEngine{wal: wal}
}

func (e *BlochMerkleEngine) SealAndChain(
	key64 [64]byte, nonce uint64, hwEntropy0 uint32, deltaNS, halfWinNS int64, plaintext []byte,
) ([]byte, [64]byte, [64]byte, error) {
	if nonce == 0 || !WithinSplitTimingWindow(deltaNS, halfWinNS) {
		return nil, [64]byte{}, [64]byte{}, errors.New("split-timing or nonce gate rejected")
	}
	ct := make([]byte, len(plaintext))
	copy(ct, plaintext)
	apply31GLotusTransform(ct, key64, nonce, hwEntropy0, false)
	tag := computeHMACTag(key64, nonce, hwEntropy0, ct)

	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.tipHash
	var chainInput []byte
	chainInput = append(chainInput, prev[:]...)
	chainInput = append(chainInput, ct...)
	chainInput = append(chainInput, tag[:]...)
	nextTip := Sovereign512Hash(chainInput)
	if e.wal != nil {
		if err := e.wal.Append(e.seq+1, nonce, ct, tag, prev, nextTip); err != nil {
			return nil, [64]byte{}, [64]byte{}, err
		}
	}
	e.tipHash = nextTip
	e.seq++
	return ct, tag, nextTip, nil
}

func UnsealLotus(key64 [64]byte, nonce uint64, hwEntropy0 uint32, deltaNS, halfWinNS int64, ct []byte, tag [64]byte) ([]byte, error) {
	if nonce == 0 || !WithinSplitTimingWindow(deltaNS, halfWinNS) {
		return nil, errors.New("split-timing or nonce gate rejected")
	}
	expected := computeHMACTag(key64, nonce, hwEntropy0, ct)
	if subtle.ConstantTimeCompare(expected[:], tag[:]) != 1 {
		return nil, errors.New("authentication tag mismatch")
	}
	pt := make([]byte, len(ct))
	copy(pt, ct)
	apply31GLotusTransform(pt, key64, nonce, hwEntropy0, true)
	return pt, nil
}

func main() {
	wal, err := OpenWalStore("bloch_bnb_wal.db")
	if err != nil {
		panic(err)
	}
	defer wal.Close()
	var key [64]byte
	for i := range key {
		key[i] = 0x37
	}
	eng := NewBlochMerkleEngine(wal)
	msg := []byte("BNB Designated Bloch Designer v2 (18D-20T-31G-256Q)")
	ct, tag, tip, err := eng.SealAndChain(key, 1, 0x17090369, 100, 500, msg)
	if err != nil {
		panic(err)
	}
	pt, err := UnsealLotus(key, 1, 0x17090369, 100, 500, ct, tag)
	if err != nil || string(pt) != string(msg) {
		panic("round-trip failed")
	}
	if err := wal.VerifyChain(); err != nil {
		panic(err)
	}
	p0 := EvaluateBlochLotusPoint(0, 0)
	p20 := EvaluateBlochLotusPoint(Ticks20T, 0)
	fmt.Printf("[%s BLOCH DESIGNER v2] SE %.1f -> SE %.1f | WAL=OK | tip=%s\n",
		ChainTicker, p0.AzimuthDeg, p20.AzimuthDeg, hex.EncodeToString(tip[:8]))
}
