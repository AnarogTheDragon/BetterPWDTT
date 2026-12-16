//go:build windows

package backend

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dpapiPrefix = "dpapi:"

// ProtectString encrypts a secret for the current Windows user via DPAPI.
func ProtectString(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	src := []byte(plain)
	inBlob := windows.DataBlob{
		Size: uint32(len(src)),
		Data: &src[0],
	}
	var outBlob windows.DataBlob
	if err := windows.CryptProtectData(&inBlob, nil, nil, 0, nil, 0, &outBlob); err != nil {
		return "", fmt.Errorf("dpapi protect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	cipherBytes := unsafe.Slice(outBlob.Data, outBlob.Size)
	return dpapiPrefix + base64.StdEncoding.EncodeToString(cipherBytes), nil
}

// UnprotectString decrypts a DPAPI-protected string. Empty strings return empty.
func UnprotectString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, dpapiPrefix) {
		return encoded, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, dpapiPrefix))
	if err != nil {
		return "", fmt.Errorf("dpapi decode: %w", err)
	}
	if len(raw) == 0 {
		return "", nil
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(raw)),
		Data: &raw[0],
	}
	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, 0, &outBlob); err != nil {
		return "", fmt.Errorf("dpapi unprotect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	plainBytes := unsafe.Slice(outBlob.Data, outBlob.Size)
	return string(plainBytes), nil
}
