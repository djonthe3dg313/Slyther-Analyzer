package main

import (
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"testing"
)

func TestBlochSEClosureAndUnitNorm(t *testing.T) {
	p0 := EvaluateBlochLotusPoint(0, 0)
	p20 := EvaluateBlochLotusPoint(Ticks20T, 0)
	if math.Abs(p0.AzimuthDeg-315.0) > 1e-12 || math.Abs(p20.AzimuthDeg-315.0) > 1e-12 {
		t.Fatalf("expected SE 315.0 closure, got %.4f -> %.4f", p0.AzimuthDeg, p20.AzimuthDeg)
	}
	for tick := 0; tick <= Ticks20T; tick++ {
		for petal := 0; petal < LotusPetals; petal++ {
			pt := EvaluateBlochLotusPoint(tick, petal)
			norm := math.Sqrt(pt.X*pt.X + pt.Y*pt.Y + pt.Z*pt.Z)
			if math.Abs(norm-1.0) > 1e-12 {
				t.Fatalf("norm drift at tick=%d petal=%d: %.15f", tick, petal, norm)
			}
		}
	}
}

func TestConcurrentStressAndWalIntegrity(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "stress_wal.db")
	wal, err := OpenWalStore(walPath)
	if err != nil {
		t.Fatalf("OpenWalStore: %v", err)
	}
	defer wal.Close()

	var key [64]byte
	for i := range key {
		key[i] = 0x5A
	}
	eng := NewBlochMerkleEngine(wal)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 1; i <= 50; i++ {
				nonce := uint64(worker*1000 + i)
				msg := []byte(fmt.Sprintf("SOVPQC-STRESS-W%d-N%d", worker, i))
				ct, tag, _, err := eng.SealAndChain(key, nonce, 0x17090369, int64(i*5), 500, msg)
				if err != nil {
					t.Errorf("SealAndChain failed: %v", err)
					return
				}
				pt, err := UnsealLotus(key, nonce, 0x17090369, int64(i*5), 500, ct, tag)
				if err != nil || string(pt) != string(msg) {
					t.Errorf("UnsealLotus mismatch: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	if err := wal.VerifyChain(); err != nil {
		t.Fatalf("WAL Merkle verification failed: %v", err)
	}
}
