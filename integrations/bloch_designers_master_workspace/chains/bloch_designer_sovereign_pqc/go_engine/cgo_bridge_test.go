//go:build cgo_rust

package main

import (
	"testing"
)

func TestCgoRustPqcRoundTrip_SOVPQC(t *testing.T) {
	pk, err := RustExportPqcPK()
	if err != nil {
		t.Fatalf("RustExportPqcPK failed: %v", err)
	}
	if len(pk) == 0 {
		t.Fatal("expected non-empty PQC public key")
	}

	pk2, err := RustExportPqcPK()
	if err != nil {
		t.Fatalf("second RustExportPqcPK failed: %v", err)
	}
	if string(pk) != string(pk2) {
		t.Fatal("PQC public key mismatch across calls; OnceLock session key not persistent")
	}

	digest := Sovereign512Hash([]byte("SOVPQC-CGO-CROSS-CHAIN-ATTESTATION"))
	sig, err := RustSignDigest(digest)
	if err != nil {
		t.Fatalf("RustSignDigest failed: %v", err)
	}
	if !RustVerifyDigest(pk, digest, sig) {
		t.Fatal("RustVerifyDigest rejected valid signature")
	}

	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[0] ^= 0xFF
	if RustVerifyDigest(pk, digest, tampered) {
		t.Fatal("RustVerifyDigest accepted tampered signature")
	}
}
