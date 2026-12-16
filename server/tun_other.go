//go:build !linux

package main

import (
	"errors"
	"os"
)

func createBasicTUNFile(_ string, _ bool) (*os.File, error) {
	return nil, errors.New("raw TUN is only supported on Linux")
}
