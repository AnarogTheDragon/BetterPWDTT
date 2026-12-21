//go:build windows && (amd64 || arm64)

package backend

import (
	"testing"
	"unsafe"
)

func TestWFPStructABIAlignment(t *testing.T) {
	if got := unsafe.Sizeof(wfpByteBlob{}); got != 16 {
		t.Fatalf("wfpByteBlob size=%d want 16", got)
	}
	if got := unsafe.Sizeof(wfpValue0{}); got != 16 {
		t.Fatalf("wfpValue0 size=%d want 16", got)
	}
	if got := unsafe.Offsetof(wfpValue0{}.value); got != 8 {
		t.Fatalf("wfpValue0.value offset=%d want 8", got)
	}
	if got := unsafe.Sizeof(wfpFilterCondition0{}); got != 40 {
		t.Fatalf("wfpFilterCondition0 size=%d want 40", got)
	}
	if got := unsafe.Offsetof(wfpFilterCondition0{}.conditionValue); got != 24 {
		t.Fatalf("wfpFilterCondition0.conditionValue offset=%d want 24", got)
	}
	if got := unsafe.Sizeof(wfpSession0{}); got != 72 {
		t.Fatalf("wfpSession0 size=%d want 72", got)
	}
	if got := unsafe.Sizeof(wfpProvider0{}); got != 64 {
		t.Fatalf("wfpProvider0 size=%d want 64", got)
	}
	if got := unsafe.Sizeof(wfpSublayer0{}); got != 72 {
		t.Fatalf("wfpSublayer0 size=%d want 72", got)
	}
	if got := unsafe.Sizeof(wfpFilter0{}); got != 200 {
		t.Fatalf("wfpFilter0 size=%d want 200", got)
	}
	if got := unsafe.Offsetof(wfpFilter0{}.action); got != 128 {
		t.Fatalf("wfpFilter0.action offset=%d want 128", got)
	}
	if got := unsafe.Offsetof(wfpFilter0{}.providerContextKey); got != 152 {
		t.Fatalf("wfpFilter0.providerContextKey offset=%d want 152", got)
	}
}
