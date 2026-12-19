package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
)

const (
	workerSendBuf      = 128
	sessionReadTimeout = 30 * time.Minute // Increased from 60s to 30min
	readBufSize        = 1600
	socketBufSize      = 625 * 1024
	keepaliveByte      = 0xFF // keepalive marker (DTLS-level или прямой obfs-кадр)
	// keepaliveInterval и режим экрана — в liveness.go.
	// keepaliveMinSize/keepaliveMaxSize: keepalive-пакет теперь не
	// фиксированного размера (было 1 байт постоянно) — случайная длина
	// 25-44 байта имитирует "тишину" OPUS в реальном звонке; постоянный
	// размер через равные интервалы — легко узнаваемый паттерн для DPI.
	keepaliveMinSize = 25
	keepaliveMaxSize = 20 // диапазон добавки к keepaliveMinSize (rand.Intn(20))
)

// obfsDirectConn — net.Conn поверх TURN relay БЕЗ DTLS.
//
// RTP-obfs (ChaCha20-Poly1305/AES-GCM AEAD, obfs.go) уже даёт полноценное
// шифрование+аутентификацию каждого пакета. DTLS поверх него был чистым
// оверхедом: self-signed сертификат с InsecureSkipVerify не добавлял
// реальной защиты, зато удваивал AEAD-обработку на пакет и требовал
// отдельного хендшейка (см. handshakeSem) на каждую из 9 воркер-сессий.
// Используется только когда tp.NoDTLS=true И useWrap=true (иначе тут вообще
// нет шифрования — тогда обязателен DTLS, см. ветку ниже).
type obfsDirectConn struct {
	relay      net.PacketConn
	peer       net.Addr
	wrapKey    []byte
	cfg        *ObfsConfig
	writeState *ObfsState
	replay     replayWindow
}

func (c *obfsDirectConn) Read(b []byte) (int, error) {
	wire := make([]byte, len(b)+128)
	for {
		n, _, err := c.relay.ReadFrom(wire)
		if err != nil {
			return 0, err
		}
		if !obfsIsRTPPacket(wire[:n]) {
			continue
		}
		m, unwrapErr := obfsUnwrapPacket(c.wrapKey, wire[:n], b)
		if unwrapErr != nil {
			continue
		}
		if !c.replay.accept(c.wrapKey, wire[:n]) {
			continue
		}
		if obfsHasExtension(wire[:n]) {
			c.writeState.EnableExtension()
			if c.cfg.Unified && obfsPeerAcceptsDual(wire[:n]) && c.writeState.EnableDual(c.wrapKey, c.cfg.SSRC) {
				log.Print(tr("[DIRECT] RTP: voice and video sent as separate streams", "[ПРЯМОЙ] RTP: голос и видео идут отдельными потоками"))
			}
		}
		return m, nil
	}
}

func (c *obfsDirectConn) Write(b []byte) (int, error) {
	wrapped, err := obfsWrapPacket(c.wrapKey, b, c.cfg, c.writeState)
	if err != nil {
		return 0, err
	}
	if _, err := c.relay.WriteTo(wrapped, c.peer); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *obfsDirectConn) Close() error                       { return nil }
func (c *obfsDirectConn) LocalAddr() net.Addr                { return c.relay.LocalAddr() }
func (c *obfsDirectConn) RemoteAddr() net.Addr               { return c.peer }
func (c *obfsDirectConn) SetDeadline(t time.Time) error      { return c.relay.SetDeadline(t) }
func (c *obfsDirectConn) SetReadDeadline(t time.Time) error  { return c.relay.SetReadDeadline(t) }
func (c *obfsDirectConn) SetWriteDeadline(t time.Time) error { return c.relay.SetWriteDeadline(t) }

// handshakeSem ограничивает одновременные DTLS-рукопожатия. Было 3: на
// 18+ потоках рукопожатия шли тройками, а одно зависшее держало слот до
// таймаута. Рукопожатие — несколько пакетов через VK и одна ECDSA-подпись,
// так что 16 параллельно не нагружают даже слабый телефон.
var handshakeSem = make(chan struct{}, 16)

// dtlsHandshakeTimeout — сколько ждать рукопожатие. Через VK оно занимает
// доли секунды; если за 20 с (с повтором полётов каждые 0,5 с) не прошло —
// дальше ждать бесполезно, лучше переподключить поток. Было 50 с.
const dtlsHandshakeTimeout = 20 * time.Second

// dtlsFlightInterval — как часто DTLS повторяет потерянный полёт
// (по умолчанию в pion 1 с).
const dtlsFlightInterval = 500 * time.Millisecond

// NullLoggerFactory подавляет шум pion в обычном режиме, а при VerboseLogs шлёт Warn/Error в DEBUG.
type NullLoggerFactory struct{}

func (n *NullLoggerFactory) NewLogger(scope string) logging.LeveledLogger {
	return &NullLogger{scope: scope}
}

type NullLogger struct{ scope string }

func (n *NullLogger) Trace(_ string)                    {}
func (n *NullLogger) Tracef(_ string, _ ...interface{}) {}
func (n *NullLogger) Debug(_ string)                    {}
func (n *NullLogger) Debugf(_ string, _ ...interface{}) {}
func (n *NullLogger) Info(_ string)                     {}
func (n *NullLogger) Infof(_ string, _ ...interface{})  {}
func (n *NullLogger) Warn(msg string) {
	VerboseWarnf("[PION/%s] %s", n.scope, msg)
}
func (n *NullLogger) Warnf(format string, args ...interface{}) {
	VerboseWarnf("[PION/%s] "+format, append([]interface{}{n.scope}, args...)...)
}
func (n *NullLogger) Error(msg string) {
	VerboseErrorf("[PION/%s] %s", n.scope, msg)
}
func (n *NullLogger) Errorf(format string, args ...interface{}) {
	VerboseErrorf("[PION/%s] "+format, append([]interface{}{n.scope}, args...)...)
}

func RunSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	cfgCoord *configCoordinator,
	configCh chan<- string,
	sessionID int,
	attemptOffset int,
	creds *Credentials,
	deviceID, password string,
	stats *Stats,
	allocateGate <-chan time.Time,
) (bool, error) {
	configDelivered := false
	var firstWrapUp uint32
	var firstWrapDown uint32
	var firstWireWrite uint32
	var firstWireRead uint32

	target, err := selectTurnTarget(tp, creds.TurnURLs, sessionID+attemptOffset)
	if err != nil {
		return false, err
	}
	turnAddr := target.Addr

	turnConn, turnConnCloser, err := dialTURNConn(ctx, target)
	if err != nil {
		return false, err
	}
	// Immediately close underlying TURN socket when ctx cancels so blocking tc.Listen()/Allocate()
	// calls never stall Disconnect/Alt+F4 waiting on STUN transaction timeouts.
	stopTurnOnCancel := context.AfterFunc(ctx, func() {
		_ = turnConnCloser.Close()
	})
	defer stopTurnOnCancel()
	defer turnConnCloser.Close()

	if attemptOffset > 0 && len(tp.Hosts) == 0 && len(creds.TurnURLs) > 1 {
		log.Printf(tr("[SESSION #%d] TURN %s (%s) [rotation #%d]", "[СЕССИЯ #%d] TURN %s (%s) [ротация #%d]"), sessionID, strings.ToUpper(target.Transport), turnAddr, attemptOffset)
	} else {
		log.Printf(tr("[SESSION #%d] TURN %s (%s)", "[СЕССИЯ #%d] TURN %s (%s)"), sessionID, strings.ToUpper(target.Transport), turnAddr)
	}

	// RequestedAddressFamily
	var addrFamily turn.RequestedAddressFamily
	if peer.IP.To4() != nil {
		addrFamily = turn.RequestedAddressFamilyIPv4
	} else {
		addrFamily = turn.RequestedAddressFamilyIPv6
	}

	// Pion's default stdnet.NewNet enumerates network interfaces through
	// NETLINK_ROUTE. Some Huawei/Honor ROMs deny that operation to apps.
	// The zero-value stdnet.Net provides everything this UDP client uses
	// without performing the unnecessary interface enumeration.
	tc, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr:         turnAddr,
		TURNServerAddr:         turnAddr,
		Conn:                   turnConn,
		Net:                    new(stdnet.Net),
		Username:               creds.User,
		Password:               creds.Pass,
		RequestedAddressFamily: addrFamily,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		return false, fmt.Errorf(tr("TURN client: %w", "TURN клиент: %w"), err)
	}
	defer tc.Close()

	if err = tc.Listen(); err != nil {
		VerboseErrorf("[SESSION #%d] TURN Listen on %s (%s) failed: %v", sessionID, turnAddr, target.Transport, err)
		return false, fmt.Errorf("TURN Listen: %w", err)
	}

	// Глобальный rate-limit на сам момент TURN Allocate (не только на старт
	// горутины воркера, см. workerDelay в group.go) — не более одной новой
	// TURN-аллокации за тик по всей группе, независимо от того, сколько
	// воркеров сейчас готовы её сделать. Без этого стаггеринг старта не
	// спасает: на нестабильной сети (ретраи/задержки Allocate) несколько
	// воркеров всё равно накладываются друг на друга и вместе выжигают
	// VK-квоту (error 486) быстрее, чем должны. Тот же приём использует
	// free-turn-proxy (internal/proxy/udprelay/loop.go, общий 200ms-тикер).
	if allocateGate != nil {
		select {
		case <-allocateGate:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}

	relay, err := tc.Allocate()
	if err != nil {
		VerboseErrorf("[SESSION #%d] TURN Allocate on %s (%s) failed: %v", sessionID, turnAddr, target.Transport, err)
		if isAuthError(err) {
			handleAuthError(creds.CacheStreamID)
		}
		errStr := err.Error()
		if strings.Contains(errStr, "Quota") || strings.Contains(errStr, "486") {
			return false, fmt.Errorf(tr("TURN quota: %w", "TURN квота: %w"), err)
		}
		return false, fmt.Errorf("TURN Allocate: %w", err)
	}
	defer relay.Close()

	// Reset error count on successful allocation
	getStreamCache(creds.CacheStreamID).errorCount.Store(0)

	log.Printf(tr("[SESSION #%d] Relay: %s", "[СЕССИЯ #%d] Relay: %s"), sessionID, relay.LocalAddr())

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	// Keepalive goroutine (TURN binding request)
	var sessionWg sync.WaitGroup
	sessionWg.Add(1)
	go func() {
		defer sessionWg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				tc.SendBindingRequest()
			}
		}
	}()

	useWrap := len(tp.WrapKey) == wrapKeyLen
	isDirect := useWrap && (tp.NoDTLS || tp.RawMode)

	var activeConn net.Conn
	var relayWg sync.WaitGroup

	if isDirect {
		// ─── Прямой режим: RTP-obfs AEAD прямо поверх TURN relay, без DTLS ───
		obfsCfg, obfsErr := NewObfsConfig(tp.ObfsMode)
		if obfsErr != nil {
			return false, fmt.Errorf("RTP-obfs config: %w", obfsErr)
		}
		obfsWriteState, obfsErr := NewObfsState()
		if obfsErr != nil {
			return false, fmt.Errorf("RTP-obfs state: %w", obfsErr)
		}
		obfsWriteState.OfferExtension()
		activeConn = &obfsDirectConn{
			relay:      relay,
			peer:       peer,
			wrapKey:    tp.WrapKey,
			cfg:        obfsCfg,
			writeState: obfsWriteState,
		}
		log.Printf(tr("[WORKER #%d] [DIRECT] No-DTLS: RTP-obfs to %s via %s", "[ВОРКЕР #%d] [ПРЯМОЙ] Без DTLS: RTP-obfs до %s через %s"), sessionID, peer, turnAddr)
	} else {
		// ─── Классический режим: DTLS поверх RTP-obfs (обратная совместимость) ───
		pipeA, pipeB := connutil.AsyncPacketPipe()
		defer pipeA.Close()
		defer pipeB.Close()

		var dtlsObfsCfg *ObfsConfig
		var obfsWriteState *ObfsState
		if useWrap {
			dtlsObfsCfg, err = NewObfsConfig(tp.ObfsMode)
			if err != nil {
				return false, fmt.Errorf("RTP-obfs config: %w", err)
			}
			obfsWriteState, err = NewObfsState()
			if err != nil {
				return false, fmt.Errorf("RTP-obfs state: %w", err)
			}
			obfsWriteState.OfferExtension()
		}

		relayWg.Add(2)
		stopRelay := context.AfterFunc(sessCtx, func() {
			_ = relay.SetDeadline(time.Now())
			_ = pipeA.SetDeadline(time.Now())
		})
		defer stopRelay()

		// relay → pipeA (UNWRAP: strip RTP header + decrypt)
		go func() {
			defer relayWg.Done()
			defer sessCancel()
			// Max incoming: RTP header (12) + AEAD tag (16) + padding.
			readBufLen := readBufSize + 128
			buf := make([]byte, readBufLen)
			plain := make([]byte, readBufSize)
			var replay replayWindow
			for {
				n, _, readErr := relay.ReadFrom(buf)
				if readErr != nil {
					if sessCtx.Err() == nil {
						VerboseErrorf("[SESSION #%d] relay.ReadFrom error (%s): %v", sessionID, relay.LocalAddr(), readErr)
					}
					return
				}
				payload := buf[:n]
				if useWrap {
					if !obfsIsRTPPacket(payload) {
						log.Printf(tr("[SESSION #%d] OBFS: unrecognized packet (%d bytes)", "[СЕССИЯ #%d] OBFS: пакет не распознан (%d байт)"), sessionID, n)
						continue
					}
					m, wrapErr := obfsUnwrapPacket(tp.WrapKey, payload, plain)
					if wrapErr != nil {
						log.Printf(tr("[SESSION #%d] OBFS: decryption failed (%d bytes): %v", "[СЕССИЯ #%d] OBFS: не расшифровался пакет (%d байт): %v"), sessionID, n, wrapErr)
						continue
					}
					if !replay.accept(tp.WrapKey, payload) {
						continue
					}
					if obfsWriteState != nil && obfsHasExtension(payload) {
						obfsWriteState.EnableExtension()
						if dtlsObfsCfg.Unified && obfsPeerAcceptsDual(payload) && obfsWriteState.EnableDual(tp.WrapKey, dtlsObfsCfg.SSRC) {
							log.Printf(tr("[SESSION #%d] RTP: voice and video sent as separate streams", "[СЕССИЯ #%d] RTP: голос и видео идут отдельными потоками"), sessionID)
						}
					}
					payload = plain[:m]
				}
				if atomic.CompareAndSwapUint32(&firstWrapUp, 0, 1) {
					log.Printf(tr("[SESSION #%d] First packet from relay %s (%d bytes)", "[СЕССИЯ #%d] Первый пакет от relay %s (%d байт)"), sessionID, relay.LocalAddr(), len(payload))
				}
				if _, writeErr := pipeA.WriteTo(payload, peer); writeErr != nil {
					if sessCtx.Err() == nil {
						VerboseErrorf("[SESSION #%d] pipeA.WriteTo %s failed: %v", sessionID, peer, writeErr)
					}
					return
				}
			}
		}()

		// pipeA → relay (WRAP: add RTP header + encrypt)
		go func() {
			defer relayWg.Done()
			defer sessCancel()
			b := make([]byte, readBufSize)
			for {
				n, _, readErr := pipeA.ReadFrom(b)
				if readErr != nil {
					if sessCtx.Err() == nil {
						VerboseErrorf("[SESSION #%d] pipeA.ReadFrom failed: %v", sessionID, readErr)
					}
					return
				}
				out := b[:n]
				if useWrap {
					if dtlsObfsCfg != nil && obfsWriteState != nil {
						wrapped, wrapErr := obfsWrapPacket(tp.WrapKey, out, dtlsObfsCfg, obfsWriteState)
						if wrapErr != nil {
							log.Printf(tr("[SESSION #%d] OBFS: wrap error: %v", "[СЕССИЯ #%d] OBFS: ошибка упаковки: %v"), sessionID, wrapErr)
							return
						}
						out = wrapped
					}
				}
				if atomic.CompareAndSwapUint32(&firstWrapDown, 0, 1) {
					log.Printf(tr("[SESSION #%d] First packet to relay %s (%d bytes)", "[СЕССИЯ #%d] Первый пакет в relay %s (%d байт)"), sessionID, relay.LocalAddr(), len(out))
				}
				if _, writeErr := relay.WriteTo(out, peer); writeErr != nil {
					if sessCtx.Err() == nil {
						VerboseErrorf("[SESSION #%d] relay.WriteTo %s failed: %v", sessionID, peer, writeErr)
					}
					return
				}
			}
		}()

		// DTLS с поддержкой Connection ID (без SNI)
		cert, err := selfsign.GenerateSelfSigned()
		if err != nil {
			return false, fmt.Errorf(tr("generate DTLS cert: %w", "генерация сертификата: %w"), err)
		}

		// Acquire handshake semaphore
		select {
		case handshakeSem <- struct{}{}:
		case <-sessCtx.Done():
			return false, sessCtx.Err()
		}

		dtlsCfg := &dtls.Config{
			Certificates:          []tls.Certificate{cert},
			InsecureSkipVerify:    true,
			ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
			CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
			MTU:                   1100,
			FlightInterval:        dtlsFlightInterval,
			// No ServerName (SNI) — less detectable by DPI
		}

		dtlsConn, err := dtls.Client(pipeB, peer, dtlsCfg)
		if err != nil {
			<-handshakeSem
			return false, fmt.Errorf(tr("DTLS client: %w", "DTLS клиент: %w"), err)
		}

		hctx, hcancel := context.WithTimeout(sessCtx, dtlsHandshakeTimeout)
		log.Printf(tr("[WORKER #%d] [DTLS] Handshake with %s via %s", "[ВОРКЕР #%d] [DTLS] Рукопожатие с %s через %s"), sessionID, peer, turnAddr)
		err = dtlsConn.HandshakeContext(hctx)
		hcancel()
		<-handshakeSem // RELEASE SEMAPHORE IMMEDIATELY AFTER HANDSHAKE

		if err != nil {
			dtlsConn.Close()
			VerboseErrorf("[SESSION #%d] DTLS handshake %s via %s failed: %v", sessionID, peer, turnAddr, err)
			if useWrap {
				errStr := strings.ToLower(err.Error())
				if strings.Contains(errStr, "deadline") || strings.Contains(errStr, "timeout") {
					return false, fmt.Errorf("WRAP_AUTH_TIMEOUT: %s", tr("DTLS timeout, password/WRAP not confirmed", "DTLS timeout, пароль/WRAP не подтверждён"))
				}
			}
			return false, fmt.Errorf(tr("DTLS handshake: %w", "DTLS хендшейк: %w"), err)
		}
		log.Printf(tr("[WORKER #%d] [DTLS] Connected to %s", "[ВОРКЕР #%d] [DTLS] Соединение с %s установлено"), sessionID, peer)
		activeConn = dtlsConn
	}
	defer activeConn.Close()
	stopConn := context.AfterFunc(sessCtx, func() {
		_ = activeConn.SetDeadline(time.Now())
		if !isDirect {
			_ = activeConn.Close()
		}
	})
	defer stopConn()

	// Запрос конфига координируется ПОСЛЕ хендшейка/инициализации, чтобы зависший
	// или мёртвый TURN relay не блокировал здоровых воркеров на 20с, а братские
	// воркеры отправляли AUTH только после привязки deviceID на сервере.
	var roleAcquired, roleReleased bool
	defer func() {
		if roleAcquired && !roleReleased {
			cfgCoord.complete(configDelivered)
		}
	}()

	getConfig, roleErr := cfgCoord.acquireRole(sessCtx)
	if roleErr != nil {
		return false, roleErr
	}
	roleAcquired = getConfig

	protoLabel := "DTLS"
	if isDirect {
		protoLabel = "Direct"
	}

	if getConfig && configCh != nil && tp.RawMode {
		log.Printf(tr("[WORKER #%d] Requesting RAW config (GETCONF_RAW, %s) via %s -> %s", "[ВОРКЕР #%d] Запрашиваю RAW-конфиг (GETCONF_RAW, %s) через %s → %s"), sessionID, protoLabel, turnAddr, peer)
		var (
			ip, dnsCSV string
			mtu        int
			confErr    error
		)
		if isDirect {
			ip, dnsCSV, mtu, confErr = RequestRawConfigDirect(activeConn, deviceID, password)
		} else {
			ip, dnsCSV, mtu, confErr = RequestRawConfig(activeConn, deviceID, password)
		}
		if confErr != nil {
			cfgCoord.complete(false)
			roleReleased = true
			log.Printf(tr("[WORKER #%d] RAW config error (releasing slot): %v", "[ВОРКЕР #%d] Ошибка RAW-конфига (освобождаю слот): %v"), sessionID, confErr)
			return false, confErr
		}
		if ip == "" {
			cfgCoord.complete(false)
			roleReleased = true
			log.Printf(tr("[WORKER #%d] Server did not assign tunnel IP yet (NOCONF), retrying...", "[ВОРКЕР #%d] Сервер пока не выдал IP туннеля (NOCONF), повторяю..."), sessionID)
			return false, fmt.Errorf("CONFIG_NOT_READY: %s", tr("server has not assigned RAWCONF yet (NOCONF)", "сервер пока не выдал RAWCONF (NOCONF)"))
		}
		conf := fmt.Sprintf("RAWCONF:%s|%s|%d", ip, dnsCSV, mtu)
		select {
		case configCh <- conf:
			configDelivered = true
			log.Printf(tr("[WORKER #%d] RAW config received, tunnel IP %s (MTU %d)", "[ВОРКЕР #%d] RAW-конфиг получен, IP туннеля %s (MTU %d)"), sessionID, ip, mtu)
		default:
			configDelivered = true
			log.Printf(tr("[WORKER #%d] RAW config already received by another worker", "[ВОРКЕР #%d] RAW-конфиг уже получен другим воркером"), sessionID)
		}
		cfgCoord.complete(true)
		roleReleased = true
	} else if getConfig && configCh != nil {
		log.Printf(tr("[WORKER #%d] Requesting WireGuard config (GETCONF, %s) via %s -> %s", "[ВОРКЕР #%d] Запрашиваю WireGuard конфиг (GETCONF, %s) через %s → %s"), sessionID, protoLabel, turnAddr, peer)
		var (
			conf    string
			confErr error
		)
		if isDirect {
			conf, confErr = RequestConfigDirect(activeConn, localPort, deviceID, password)
		} else {
			conf, confErr = RequestConfig(activeConn, localPort, deviceID, password)
		}
		if confErr != nil {
			cfgCoord.complete(false)
			roleReleased = true
			log.Printf(tr("[WORKER #%d] WG config error (releasing slot): %v", "[ВОРКЕР #%d] Ошибка WG-конфига (освобождаю слот): %v"), sessionID, confErr)
			return false, confErr
		}
		if conf == "" {
			cfgCoord.complete(false)
			roleReleased = true
			log.Printf(tr("[WORKER #%d] Server did not assign WireGuard config yet (NOCONF), retrying...", "[ВОРКЕР #%d] Сервер пока не выдал WireGuard-конфиг (NOCONF), повторяю..."), sessionID)
			return false, fmt.Errorf("CONFIG_NOT_READY: %s", tr("server has not assigned WireGuard config yet (NOCONF)", "сервер пока не выдал WireGuard конфиг (NOCONF)"))
		}
		select {
		case configCh <- conf:
			configDelivered = true
			log.Printf(tr("[WORKER #%d] WireGuard config received", "[ВОРКЕР #%d] WireGuard-конфиг получен"), sessionID)
		default:
			configDelivered = true
			log.Printf(tr("[WORKER #%d] Config already received by another worker", "[ВОРКЕР #%d] Конфиг уже получен другим воркером"), sessionID)
		}
		cfgCoord.complete(true)
		roleReleased = true
	} else {
		DebugLogf("[WORKER #%d] Sending AUTH (%s -> %s via %s)", sessionID, turnAddr, peer, protoLabel)
		if authErr := SendAuth(activeConn, deviceID, password); authErr != nil {
			log.Printf(tr("[WORKER #%d] Auth error: %v", "[ВОРКЕР #%d] Ошибка авторизации: %v"), sessionID, authErr)
			return false, fmt.Errorf(tr("AUTH error: %w", "ошибка AUTH: %w"), authErr)
		}
	}

	stats.ActiveConnections.Add(1)
	defer stats.ActiveConnections.Add(-1)

	log.Printf(tr("[WORKER #%d] [READY] Stream active: TURN %s (relay %s) -> server %s", "[ВОРКЕР #%d] [READY] Поток работает: TURN %s (relay %s) → сервер %s"), sessionID, turnAddr, relay.LocalAddr(), peer)
	if getVkAuthMode() == vkAuthModeTeams {
		confirmTeamsStored(getCacheID(creds.CacheStreamID))
	}

	// Регистрация в диспетчере
	slot := &WorkerSlot{
		ID:     sessionID,
		SendCh: make(chan []byte, workerSendBuf),
		PrioCh: make(chan []byte, prioBuf),
	}
	d.Register(slot)
	defer d.Unregister(slot)

	// Proxy activeConn ↔ Dispatcher
	var proxyWg sync.WaitGroup
	proxyWg.Add(3) // +1 for keepalive goroutine
	sessionErrCh := make(chan error, 1)

	if tp.RawMode {
		// Транспорт — UDP через TURN, у сервера нет способа узнать о разрыве
		// соединения кроме таймаута (см. handleConnRaw). Явно сообщаем о
		// намеренном отключении, чтобы сервер сразу освободил слот в
		// rawRouter вместо того чтобы ждать простоя — иначе "мёртвые"
		// соединения от прошлого сеанса засоряют round-robin в downlinkLoop
		// при быстром переподключении того же устройства.
		go func() {
			select {
			case <-ctx.Done():
				_ = activeConn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = activeConn.Write([]byte("DISCONNECT_RAW:" + deviceID))
			case <-sessCtx.Done():
			}
		}()
	}

	// Keepalive: prevents TURN allocation timeout and idle disconnect.
	// Пакет не пишется напрямую в activeConn (это была бы вторая горутина,
	// конкурирующая за conn с основным Writer'ом ниже) — кладётся в
	// slot.PrioCh неблокирующе, тем же путём, что и мелкие ACK-пакеты, и
	// уходит через единственную writer-горутину.
	liveness := newSessionLiveness(time.Now())
	go func() {
		defer proxyWg.Done()
		t := time.NewTicker(livenessTick)
		defer t.Stop()

		didBytes := make([]byte, 16)
		copy(didBytes, deviceID)
		planner := newLivenessPlanner(liveness, time.Now())

		for {
			select {
			case <-sessCtx.Done():
				return
			case now := <-t.C:
				st := planner.step(now, lowPowerMode.Load())
				if st.dead {
					log.Printf(tr("[WORKER #%d] Server %s silent for %ds, reconnecting", "[ВОРКЕР #%d] Сервер %s молчит %d с, переподключаю поток"), sessionID, peer, int(st.silent.Seconds()))
					select {
					case sessionErrCh <- fmt.Errorf(tr("stream unresponsive for %ds", "поток не отвечает %d с"), int(st.silent.Seconds())):
					default:
					}
					sessCancel()
					return
				}
				if !st.sendKeepalive {
					continue
				}
				size := keepaliveMinSize + rand.Intn(keepaliveMaxSize)
				pkt := getPktBuf(size)
				pkt[0] = keepaliveByte
				copy(pkt[1:17], didBytes)
				for i := 17; i < size; i++ {
					pkt[i] = keepaliveByte
				}
				select {
				case slot.PrioCh <- pkt:
				default:
					putPktBuf(pkt)
				}
			}
		}
	}()

	// Writer: dispatcher → activeConn. PrioCh (мелкие пакеты/ACK) всегда
	// проверяется первым, минуя SendCh с обычными данными — иначе ACK может
	// простоять в очереди за большим chunk'ом данных.
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		defer func() {
			for {
				select {
				case p := <-slot.PrioCh:
					putPktBuf(p)
				default:
					goto drainSend
				}
			}
		drainSend:
			for {
				select {
				case p := <-slot.SendCh:
					putPktBuf(p)
				default:
					return
				}
			}
		}()
		for {
			var pkt []byte
			var ok bool
			select {
			case pkt, ok = <-slot.PrioCh:
			default:
				select {
				case <-sessCtx.Done():
					return
				case pkt, ok = <-slot.PrioCh:
				case pkt, ok = <-slot.SendCh:
				}
			}
			if !ok {
				return
			}
			// 3с, не sessionReadTimeout (30 мин). Запись пишет в
			// UDP-сокет к TURN relay, а не читает долгоживущее соединение;
			// 30-минутный дедлайн означал, что зависшая запись (переполненный
			// сокет-буфер ОС, плохая сеть) держала бы Writer колом полчаса,
			// пока очередь SendCh/PrioCh этого воркера копится и/или дропается
			// диспетчером выше (см. readLoop в dispatcher.go).
			_ = activeConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if atomic.CompareAndSwapUint32(&firstWireWrite, 0, 1) {
				log.Printf(tr("[WORKER #%d] First packet to server (%d bytes)", "[ВОРКЕР #%d] Первый пакет к серверу (%d байт)"), sessionID, len(pkt))
			}
			_, writeErr := activeConn.Write(pkt)
			putPktBuf(pkt)
			if writeErr != nil {
				log.Printf(tr("[WORKER #%d] Write error: %v", "[ВОРКЕР #%d] Ошибка записи: %v"), sessionID, writeErr)
				select {
				case sessionErrCh <- fmt.Errorf("transport writer: %w", writeErr):
				default:
				}
				return
			}
		}
	}()

	// Reader: activeConn → dispatcher
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		b := make([]byte, 2000)
		for {
			_ = activeConn.SetReadDeadline(time.Now().Add(sessionReadTimeout))
			n, readErr := activeConn.Read(b)
			if readErr != nil {
				if sessCtx.Err() != nil {
					return
				}
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				log.Printf(tr("[WORKER #%d] Read error: %v", "[ВОРКЕР #%d] Ошибка чтения: %v"), sessionID, readErr)
				select {
				case sessionErrCh <- fmt.Errorf("transport reader: %w", readErr):
				default:
				}
				return
			}

			// Ответ сервера на keepalive — пульс для проверки живости.
			if n == 1 && b[0] == keepaliveByte {
				liveness.notePong(time.Now())
				continue
			}
			liveness.noteRx(time.Now())

			if atomic.CompareAndSwapUint32(&firstWireRead, 0, 1) {
				log.Printf(tr("[WORKER #%d] First packet from server (%d bytes)", "[ВОРКЕР #%d] Первый пакет от сервера (%d байт)"), sessionID, n)
			}

			pkt := getPktBuf(n)
			copy(pkt, b[:n])
			select {
			case d.ReturnCh <- pkt:
			case <-sessCtx.Done():
				putPktBuf(pkt)
				return
			default:
				// ReturnCh полон — пакет дропается, но эта горутина не
				// блокируется. Раньше здесь не было default: если writeLoop
				// не успевал разгружать ReturnCh (например TUN.Write тормозит
				// на конкретном устройстве), Reader вставал колом на этом
				// select и переставал читать activeConn.Read() вообще — то
				// есть новые пакеты от сервера (включая реальные ответы на
				// пользовательский трафик) переставали вычитываться из
				// UDP-сокета ОС и терялись там, а не здесь. Один раз
				// заполнившийся канал убивал весь дальнейший приём для этого
				// воркера — select должен быть неблокирующим.
				putPktBuf(pkt)
			}
		}
	}()

	proxyWg.Wait()
	sessCancel()
	relayWg.Wait()
	sessionWg.Wait()
	log.Printf(tr("[SESSION #%d] Ended", "[СЕССИЯ #%d] Завершена"), sessionID)
	select {
	case sessionErr := <-sessionErrCh:
		VerboseErrorf("[SESSION #%d] exiting with error: %v", sessionID, sessionErr)
		return configDelivered, sessionErr
	default:
	}
	DebugLogf("[SESSION #%d] exited cleanly (ctxErr=%v)", sessionID, ctx.Err())
	return configDelivered, nil
}

func RunPing(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
) (int64, error) {
	return RunPingWithDevice(ctx, tp, peer, creds, "", "")
}

// RunPingWithDevice runs a leak-free end-to-end TURN + RTP-obfs + (DTLS or Direct/Raw) probe,
// rotating across all available TURN relays when a relay stalls or drops packets.
func RunPingWithDevice(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	deviceID, password string,
) (int64, error) {
	attempts := len(creds.TurnURLs)
	if len(tp.Hosts) > attempts {
		attempts = len(tp.Hosts)
	}
	if attempts < 1 {
		attempts = 1
	}

	var lastErr error
	for idx := 0; idx < attempts; idx++ {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		perAttempt := 8 * time.Second
		if attempts == 1 {
			perAttempt = 15 * time.Second
		}
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < perAttempt {
				perAttempt = rem
			}
		}
		if perAttempt <= 0 {
			perAttempt = time.Second
		}

		actx, acancel := context.WithTimeout(ctx, perAttempt)
		rtt, err := runSinglePing(actx, tp, peer, creds, idx, deviceID, password)
		acancel()
		if err == nil {
			return rtt, nil
		}
		lastErr = err
		if strings.Contains(err.Error(), "FATAL_AUTH") {
			return 0, err
		}
		DebugLogf("[PING] relay attempt %d/%d (%s) failed: %v", idx+1, attempts, peer, err)
	}
	if lastErr == nil {
		lastErr = errors.New("ping failed")
	}
	return 0, lastErr
}

func runSinglePing(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	turnIdx int,
	deviceID, password string,
) (int64, error) {
	startPing := time.Now()

	target, err := selectTurnTarget(tp, creds.TurnURLs, turnIdx)
	if err != nil {
		return 0, err
	}
	turnAddr := target.Addr

	turnConn, turnConnCloser, err := dialTURNConn(ctx, target)
	if err != nil {
		return 0, err
	}
	stopTurnOnCancel := context.AfterFunc(ctx, func() {
		_ = turnConnCloser.Close()
	})
	defer stopTurnOnCancel()
	defer turnConnCloser.Close()

	var addrFamily turn.RequestedAddressFamily
	if peer.IP.To4() != nil {
		addrFamily = turn.RequestedAddressFamilyIPv4
	} else {
		addrFamily = turn.RequestedAddressFamilyIPv6
	}

	tc, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr:         turnAddr,
		TURNServerAddr:         turnAddr,
		Conn:                   turnConn,
		Net:                    new(stdnet.Net),
		Username:               creds.User,
		Password:               creds.Pass,
		RequestedAddressFamily: addrFamily,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		return 0, err
	}
	defer tc.Close()

	if err = tc.Listen(); err != nil {
		return 0, err
	}

	relay, err := tc.Allocate()
	if err != nil {
		return 0, err
	}
	defer relay.Close()

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	stopRelay := context.AfterFunc(sessCtx, func() {
		_ = relay.SetDeadline(time.Now())
	})
	defer stopRelay()

	useWrap := len(tp.WrapKey) == wrapKeyLen
	var obfsCfg *ObfsConfig
	var obfsWriteState *ObfsState
	if useWrap {
		obfsCfg, err = NewObfsConfig(tp.ObfsMode)
		if err != nil {
			return 0, fmt.Errorf("RTP-obfs config: %w", err)
		}
		obfsWriteState, err = NewObfsState()
		if err != nil {
			return 0, fmt.Errorf("RTP-obfs state: %w", err)
		}
		obfsWriteState.OfferExtension()
	}

	if useWrap && (tp.NoDTLS || tp.RawMode) && deviceID != "" && password != "" {
		direct := &obfsDirectConn{
			relay:      relay,
			peer:       peer,
			wrapKey:    tp.WrapKey,
			cfg:        obfsCfg,
			writeState: obfsWriteState,
		}
		if tp.RawMode {
			_, _, _, cfgErr := RequestRawConfigDirect(direct, deviceID, password)
			if cfgErr != nil {
				return 0, cfgErr
			}
		} else {
			_, cfgErr := RequestConfigDirect(direct, "9000", deviceID, password)
			if cfgErr != nil {
				return 0, cfgErr
			}
		}
		return time.Since(startPing).Milliseconds(), nil
	}

	pipeA, pipeB := connutil.AsyncPacketPipe()
	var dtlsConn *dtls.Conn
	var relayWg sync.WaitGroup
	defer func() {
		sessCancel()
		if dtlsConn != nil {
			_ = dtlsConn.Close()
		}
		_ = pipeB.Close()
		_ = pipeA.Close()
		_ = relay.SetDeadline(time.Now())
		_ = relay.Close()
		relayWg.Wait()
	}()

	relayWg.Add(2)
	// relay → pipeA
	go func() {
		defer relayWg.Done()
		defer sessCancel()
		buf := make([]byte, readBufSize+128)
		plain := make([]byte, readBufSize)
		var replay replayWindow
		for {
			n, _, rErr := relay.ReadFrom(buf)
			if rErr != nil {
				return
			}
			payload := buf[:n]
			if useWrap {
				if !obfsIsRTPPacket(payload) {
					continue
				}
				m, uErr := obfsUnwrapPacket(tp.WrapKey, payload, plain)
				if uErr != nil {
					continue
				}
				if !replay.accept(tp.WrapKey, payload) {
					continue
				}
				if obfsWriteState != nil && obfsHasExtension(payload) {
					obfsWriteState.EnableExtension()
					if obfsCfg != nil && obfsCfg.Unified && obfsPeerAcceptsDual(payload) {
						obfsWriteState.EnableDual(tp.WrapKey, obfsCfg.SSRC)
					}
				}
				payload = plain[:m]
			}
			if _, wErr := pipeA.WriteTo(payload, peer); wErr != nil {
				return
			}
		}
	}()

	// pipeA → relay
	go func() {
		defer relayWg.Done()
		defer sessCancel()
		b := make([]byte, readBufSize)
		for {
			n, _, rErr := pipeA.ReadFrom(b)
			if rErr != nil {
				return
			}
			out := b[:n]
			if useWrap {
				wrapped, wErr := obfsWrapPacket(tp.WrapKey, out, obfsCfg, obfsWriteState)
				if wErr != nil {
					return
				}
				out = wrapped
			}
			if _, wErr := relay.WriteTo(out, peer); wErr != nil {
				return
			}
		}
	}()

	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return 0, err
	}

	dtlsCfg := &dtls.Config{
		Certificates:          []tls.Certificate{cert},
		InsecureSkipVerify:    true,
		ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
		CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
		MTU:                   1100,
		FlightInterval:        dtlsFlightInterval,
	}

	dtlsConn, err = dtls.Client(pipeB, peer, dtlsCfg)
	if err != nil {
		return 0, err
	}

	if err := dtlsConn.HandshakeContext(sessCtx); err != nil {
		return 0, err
	}

	return time.Since(startPing).Milliseconds(), nil
}
