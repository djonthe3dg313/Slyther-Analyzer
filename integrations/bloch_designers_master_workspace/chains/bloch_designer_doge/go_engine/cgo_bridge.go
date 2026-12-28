//go:build cgo_rust

package main

/*
#cgo CFLAGS: -I../include
#cgo LDFLAGS: -L../rust_engine/target/release -lbloch_designer_doge -lm -ldl -lpthread
#include "bloch_designer_doge.h"
*/
import "C"
import (
	"errors"
	"unsafe"
)

func RustExportPqcPK() ([]byte, error) {
	buf := make([]byte, C.BLOCH_DOGE_PQC_PK_BYTES)
	rc := C.bloch_doge_export_pqc_pk((*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if rc < 0 {
		return nil, errors.New("rust pqc pk export failed")
	}
	return buf[:int(rc)], nil
}

func RustSignDigest(digest [64]byte) ([]byte, error) {
	sig := make([]byte, C.BLOCH_DOGE_PQC_SIG_BYTES)
	rc := C.bloch_doge_sign_digest(
		(*C.uint8_t)(unsafe.Pointer(&digest[0])), 64,
		(*C.uint8_t)(unsafe.Pointer(&sig[0])), C.size_t(len(sig)),
	)
	if rc < 0 {
		return nil, errors.New("rust pqc sign failed")
	}
	return sig[:int(rc)], nil
}

func RustVerifyDigest(pk []byte, digest [64]byte, sig []byte) bool {
	rc := C.bloch_doge_verify_digest(
		(*C.uint8_t)(unsafe.Pointer(&pk[0])), C.size_t(len(pk)),
		(*C.uint8_t)(unsafe.Pointer(&digest[0])), 64,
		(*C.uint8_t)(unsafe.Pointer(&sig[0])), C.size_t(len(sig)),
	)
	return rc == 0
}
