//go:build windows && (amd64 || arm64)

package backend

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Dynamic Windows Filtering Platform (WFP) DNS leak protection.
// Opens an FWPM_SESSION_FLAG_DYNAMIC session so the Windows kernel automatically
// deletes all filters if BetterPWDTT exits, crashes, or is terminated via Task Manager.
// Only plaintext outbound DNS (UDP/TCP port 53) outside the BetterPWDTT Wintun adapter
// is blocked; BetterPWDTT.exe itself (GoDNS for VK), loopback, and all non-DNS traffic remain permitted.

var (
	modFwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0          = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0         = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmProviderAdd0         = modFwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmSubLayerAdd0         = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0           = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmTransactionBegin0    = modFwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0   = modFwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0    = modFwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmGetAppIdFromFileName = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0          = modFwpuclnt.NewProc("FwpmFreeMemory0")
)

const (
	wfpSessionFlagDynamic     uint32 = 0x00000001
	wfpRpcCAuthnWinNT         uint32 = 10
	wfpActionFlagTerminating  uint32 = 0x00001000
	wfpActionBlock            uint32 = 0x00000001 | wfpActionFlagTerminating
	wfpActionPermit           uint32 = 0x00000002 | wfpActionFlagTerminating
	wfpMatchEqual             uint32 = 0
	wfpMatchFlagsAllSet       uint32 = 6
	wfpConditionFlagLoopback  uint32 = 0x00000001
	wfpDataUint8              uint32 = 1
	wfpDataUint16             uint32 = 2
	wfpDataUint32             uint32 = 3
	wfpDataUint64             uint32 = 4
	wfpDataByteBlob           uint32 = 12
	wfpProtoTCP               uint8  = 6
	wfpProtoUDP               uint8  = 17
)

var (
	wfpLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	wfpLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	wfpCondIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	wfpCondIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	wfpCondIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	wfpCondALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	wfpCondFlags = windows.GUID{
		Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
)

type wfpByteBlob struct {
	size uint32
	data *uint8
}

type wfpDisplayData0 struct {
	name        *uint16
	description *uint16
}

type wfpValue0 struct {
	dataType uint32
	value    uintptr
}

type wfpAction0 struct {
	actionType uint32
	filterType windows.GUID
}

type wfpFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue wfpValue0
}

type wfpSession0 struct {
	sessionKey           windows.GUID
	displayData          wfpDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processId            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           uint8
}

type wfpProvider0 struct {
	providerKey  windows.GUID
	displayData  wfpDisplayData0
	flags        uint32
	providerData wfpByteBlob
	serviceName  *uint16
}

type wfpSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  wfpDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData wfpByteBlob
	weight       uint16
}

type wfpFilter0 struct {
	filterKey           windows.GUID
	displayData         wfpDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        wfpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              wfpValue0
	numFilterConditions uint32
	filterCondition     *wfpFilterCondition0
	action              wfpAction0
	padAfterAction      [4]byte
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     wfpValue0
}

type wfpDNSLeakGuard struct {
	mu      sync.Mutex
	session uintptr
}

func makeWFPDisplayData(name, desc string) (wfpDisplayData0, []*uint16, error) {
	nPtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return wfpDisplayData0{}, nil, err
	}
	dPtr, err := windows.UTF16PtrFromString(desc)
	if err != nil {
		return wfpDisplayData0{}, nil, err
	}
	return wfpDisplayData0{name: nPtr, description: dPtr}, []*uint16{nPtr, dPtr}, nil
}

func wfpErr(name string, r1 uintptr) error {
	if r1 == 0 {
		return nil
	}
	return fmt.Errorf("%s: 0x%08X (%w)", name, uint32(r1), syscall.Errno(r1))
}

func (g *wfpDNSLeakGuard) Enable(tunLUID uint64) error {
	if tunLUID == 0 {
		return errors.New("Wintun interface LUID unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.disableLocked()

	if err := modFwpuclnt.Load(); err != nil {
		return fmt.Errorf("load fwpuclnt.dll: %w", err)
	}

	sessDisplay, sessKeep, err := makeWFPDisplayData("BetterPWDTT DNS Guard", "Dynamic DNS leak protection session")
	if err != nil {
		return err
	}
	sess := wfpSession0{
		displayData:          sessDisplay,
		flags:                wfpSessionFlagDynamic,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	var handle uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(wfpRpcCAuthnWinNT),
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&handle)),
	)
	runtime.KeepAlive(sessKeep)
	runtime.KeepAlive(&sess)
	if err := wfpErr("FwpmEngineOpen0", r1); err != nil {
		return err
	}

	if err := installDNSPolicyFilters(handle, tunLUID); err != nil {
		_, _, _ = procFwpmEngineClose0.Call(handle)
		return err
	}
	g.session = handle
	return nil
}

func (g *wfpDNSLeakGuard) Disable() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.disableLocked()
}

func (g *wfpDNSLeakGuard) disableLocked() {
	if g.session != 0 {
		_, _, _ = procFwpmEngineClose0.Call(g.session)
		g.session = 0
	}
}

func (g *wfpDNSLeakGuard) Active() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.session != 0
}

func installDNSPolicyFilters(session uintptr, tunLUID uint64) error {
	r1, _, _ := procFwpmTransactionBegin0.Call(session, 0)
	if err := wfpErr("FwpmTransactionBegin0", r1); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(session)
		}
	}()

	providerKey, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	sublayerKey, err := windows.GenerateGUID()
	if err != nil {
		return err
	}

	provDisplay, provKeep, err := makeWFPDisplayData("BetterPWDTT", "BetterPWDTT DNS leak guard provider")
	if err != nil {
		return err
	}
	provider := wfpProvider0{
		providerKey: providerKey,
		displayData: provDisplay,
	}
	r1, _, _ = procFwpmProviderAdd0.Call(session, uintptr(unsafe.Pointer(&provider)), 0)
	runtime.KeepAlive(provKeep)
	runtime.KeepAlive(&provider)
	if err := wfpErr("FwpmProviderAdd0", r1); err != nil {
		return err
	}

	subDisplay, subKeep, err := makeWFPDisplayData("BetterPWDTT DNS Leak Guard", "Permit tunnel/app/loopback DNS and block outside plaintext port 53")
	if err != nil {
		return err
	}
	sublayer := wfpSublayer0{
		subLayerKey: sublayerKey,
		displayData: subDisplay,
		providerKey: &providerKey,
		weight:      ^uint16(0),
	}
	r1, _, _ = procFwpmSubLayerAdd0.Call(session, uintptr(unsafe.Pointer(&sublayer)), 0)
	runtime.KeepAlive(subKeep)
	runtime.KeepAlive(&sublayer)
	if err := wfpErr("FwpmSubLayerAdd0", r1); err != nil {
		return err
	}

	addFilter := func(name string, layer windows.GUID, action uint32, weight uint8, conds []wfpFilterCondition0) error {
		disp, keep, err := makeWFPDisplayData(name, "BetterPWDTT DNS leak guard filter")
		if err != nil {
			return err
		}
		var condPtr *wfpFilterCondition0
		if len(conds) > 0 {
			condPtr = &conds[0]
		}
		var filterID uint64
		f := wfpFilter0{
			displayData:         disp,
			providerKey:         &providerKey,
			layerKey:            layer,
			subLayerKey:         sublayerKey,
			weight:              wfpValue0{dataType: wfpDataUint8, value: uintptr(weight)},
			numFilterConditions: uint32(len(conds)),
			filterCondition:     condPtr,
			action:              wfpAction0{actionType: action},
		}
		r1, _, _ := procFwpmFilterAdd0.Call(session, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&filterID)))
		runtime.KeepAlive(keep)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(&f)
		return wfpErr("FwpmFilterAdd0("+name+")", r1)
	}

	port53Cond := wfpFilterCondition0{
		fieldKey:  wfpCondIPRemotePort,
		matchType: wfpMatchEqual,
		conditionValue: wfpValue0{
			dataType: wfpDataUint16,
			value:    uintptr(53),
		},
	}

	// 1. Permit BetterPWDTT.exe itself on port 53 (so GoDNS / VK auth queries on physical NIC continue working).
	if exePath, exeErr := os.Executable(); exeErr == nil && exePath != "" {
		if exePtr, pErr := windows.UTF16PtrFromString(exePath); pErr == nil {
			var appBlob *wfpByteBlob
			r1, _, _ := procFwpmGetAppIdFromFileName.Call(uintptr(unsafe.Pointer(exePtr)), uintptr(unsafe.Pointer(&appBlob)))
			runtime.KeepAlive(exePtr)
			if r1 == 0 && appBlob != nil {
				defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appBlob)))
				appConds := []wfpFilterCondition0{
					port53Cond,
					{
						fieldKey:  wfpCondALEAppID,
						matchType: wfpMatchEqual,
						conditionValue: wfpValue0{
							dataType: wfpDataByteBlob,
							value:    uintptr(unsafe.Pointer(appBlob)),
						},
					},
				}
				if err := addFilter("Permit BetterPWDTT DNS (IPv4)", wfpLayerALEAuthConnectV4, wfpActionPermit, 15, appConds); err != nil {
					return err
				}
				if err := addFilter("Permit BetterPWDTT DNS (IPv6)", wfpLayerALEAuthConnectV6, wfpActionPermit, 15, appConds); err != nil {
					return err
				}
			}
		}
	}

	// 2. Permit loopback DNS (e.g. 127.0.0.1:53 / ::1:53 local stubs).
	loopConds := []wfpFilterCondition0{
		port53Cond,
		{
			fieldKey:  wfpCondFlags,
			matchType: wfpMatchFlagsAllSet,
			conditionValue: wfpValue0{
				dataType: wfpDataUint32,
				value:    uintptr(wfpConditionFlagLoopback),
			},
		},
	}
	if err := addFilter("Permit loopback DNS (IPv4)", wfpLayerALEAuthConnectV4, wfpActionPermit, 14, loopConds); err != nil {
		return err
	}
	if err := addFilter("Permit loopback DNS (IPv6)", wfpLayerALEAuthConnectV6, wfpActionPermit, 14, loopConds); err != nil {
		return err
	}

	// 3. Permit DNS exiting over BetterPWDTT Wintun interface.
	luidVal := tunLUID
	tunConds := []wfpFilterCondition0{
		port53Cond,
		{
			fieldKey:  wfpCondIPLocalInterface,
			matchType: wfpMatchEqual,
			conditionValue: wfpValue0{
				dataType: wfpDataUint64,
				value:    uintptr(unsafe.Pointer(&luidVal)),
			},
		},
	}
	if err := addFilter("Permit Wintun DNS (IPv4)", wfpLayerALEAuthConnectV4, wfpActionPermit, 13, tunConds); err != nil {
		return err
	}
	runtime.KeepAlive(&luidVal)

	// 4. Block all remaining outbound plaintext DNS (UDP/TCP port 53) on IPv4 & IPv6.
	dnsBlockConds := []wfpFilterCondition0{
		{
			fieldKey:  wfpCondIPRemotePort,
			matchType: wfpMatchEqual,
			conditionValue: wfpValue0{
				dataType: wfpDataUint16,
				value:    uintptr(53),
			},
		},
		{
			fieldKey:  wfpCondIPProtocol,
			matchType: wfpMatchEqual,
			conditionValue: wfpValue0{
				dataType: wfpDataUint8,
				value:    uintptr(wfpProtoUDP),
			},
		},
		{
			fieldKey:  wfpCondIPProtocol,
			matchType: wfpMatchEqual,
			conditionValue: wfpValue0{
				dataType: wfpDataUint8,
				value:    uintptr(wfpProtoTCP),
			},
		},
	}
	if err := addFilter("Block outside DNS (IPv4)", wfpLayerALEAuthConnectV4, wfpActionBlock, 12, dnsBlockConds); err != nil {
		return err
	}
	if err := addFilter("Block outside DNS (IPv6)", wfpLayerALEAuthConnectV6, wfpActionBlock, 12, dnsBlockConds); err != nil {
		return err
	}

	r1, _, _ = procFwpmTransactionCommit0.Call(session)
	if err := wfpErr("FwpmTransactionCommit0", r1); err != nil {
		return err
	}
	committed = true
	return nil
}
