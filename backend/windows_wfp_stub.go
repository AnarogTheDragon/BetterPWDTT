//go:build !windows || (!amd64 && !arm64)

package backend

import "errors"

type wfpDNSLeakGuard struct{}

func (g *wfpDNSLeakGuard) Enable(_ uint64) error {
	return errors.New("WFP DNS leak protection is only supported on 64-bit Windows")
}

func (g *wfpDNSLeakGuard) Disable() {}

func (g *wfpDNSLeakGuard) Active() bool { return false }
