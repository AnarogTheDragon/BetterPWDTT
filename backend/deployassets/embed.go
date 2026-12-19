package deployassets

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"strings"
)

//go:embed deploy_en.sh
var deployScriptEN []byte

//go:embed deploy_ru.sh
var deployScriptRU []byte

//go:embed wdtt-server-linux-amd64.gz
var serverLinuxAMD64GZ []byte

//go:embed wdtt-server-linux-arm64.gz
var serverLinuxARM64GZ []byte

// DeployScriptForLanguage returns the embedded qWDTT-compatible VPS deploy script matching
// the configured UI/program language ("ru" -> Russian, everything else -> English fallback).
func DeployScriptForLanguage(lang string) []byte {
	if strings.EqualFold(strings.TrimSpace(lang), "ru") {
		return append([]byte(nil), deployScriptRU...)
	}
	return append([]byte(nil), deployScriptEN...)
}

// DeployScript returns the default (English) embedded qWDTT-compatible VPS deploy script.
func DeployScript() []byte {
	return DeployScriptForLanguage("en")
}

// ServerBinaryForArch decompresses the embedded Linux wdtt-server binary matching `uname -m`.
func ServerBinaryForArch(unameM string) (arch string, bin []byte, err error) {
	norm := strings.ToLower(strings.TrimSpace(unameM))
	var gz []byte
	switch norm {
	case "x86_64", "amd64":
		arch = "amd64"
		gz = serverLinuxAMD64GZ
	case "aarch64", "arm64":
		arch = "arm64"
		gz = serverLinuxARM64GZ
	default:
		return "", nil, fmt.Errorf("unsupported VPS architecture %q (supported: x86_64, aarch64)", unameM)
	}
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return "", nil, fmt.Errorf("open embedded server archive: %w", err)
	}
	defer r.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		return "", nil, fmt.Errorf("decompress server binary: %w", err)
	}
	return arch, out, nil
}
