//go:build !linux

package main

import (
	"errors"

	"golang.zx2c4.com/wireguard/device"
)

func startUserspaceWG(_ *wgKeys, _ int) (*device.Device, error) {
	return nil, errors.New("userspace WireGuard server is only supported on Linux")
}
