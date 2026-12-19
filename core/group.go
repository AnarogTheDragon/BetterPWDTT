package core

import (
	"context"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const workersPerGroup = 9

// Режим аккаунта VK: у каждой ссылки свои TURN-креды и своя квота VK —
// 10 relay на ссылку, квоты разных ссылок независимы (замер 02.12.2026).
// По умолчанию 8: 2 relay запаса, пока VK не отпустил соединения, брошенные
// при смене сети. Пользователь может выбрать 1..10 (SettingsStore
// VK_ACCOUNT_*_WORKERS_PER_HASH).
const (
	accountDefaultWorkersPerHash = 8
	accountMaxWorkersPerHash     = 10
)

// clampAccountPerHash приводит «потоков на ссылку» к 1..10; 0 и меньше —
// значение по умолчанию (старые приложения флаг не передают).
func clampAccountPerHash(n int) int {
	if n <= 0 {
		return accountDefaultWorkersPerHash
	}
	if n > accountMaxWorkersPerHash {
		return accountMaxWorkersPerHash
	}
	return n
}

// accountWorkerPlan — сколько потоков запускать в режиме аккаунта и по сколько
// в группе. Группа = одна ссылка (WorkerGroup берёт хеш по номеру группы),
// поэтому групп не больше, чем ссылок, и квота ни одной ссылки не превышается.
func accountWorkerPlan(requested, perHash, hashCount int) (total, groupSize int) {
	groupSize = clampAccountPerHash(perHash)
	if hashCount < 1 {
		hashCount = 1
	}
	total = requested
	if max := groupSize * hashCount; total > max {
		total = max
	}
	if total < 1 {
		total = 1
	}
	return total, groupSize
}

const allocateGateInterval = 100 * time.Millisecond

// quotaRetryDelay — пауза после «Allocation Quota Reached» (486). Раньше
// было 30-60 с с первого же раза: при массовом переподключении (сервер
// вернулся, сменилась сеть) один поток, наткнувшийся на квоту, выпадал на
// полминуты, хотя слоты освобождаются за секунды. Теперь 2 → 4 → 8 → 16 →
// 30 с плюс разброс; со второго раза берутся свежие креды.
func quotaRetryDelay(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	d := 2 * time.Second
	for i := 1; i < streak && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d + time.Duration(rand.Intn(1000))*time.Millisecond
}

// workerRetryDelay — пауза перед повтором упавшего потока: 0,5 с с
// удвоением до 8 с плюс разброс, чтобы потоки не ломились разом. Раньше
// было 5-15 с на любую ошибку, и поток, споткнувшийся на старте, выпадал
// из набора на десяток секунд.
func workerRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := 500 * time.Millisecond
	for i := 1; i < attempt && d < 8*time.Second; i++ {
		d *= 2
	}
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d + time.Duration(rand.Intn(500))*time.Millisecond
}

// configCoordinator сериализует запрос GETCONF/GETCONF_RAW ПОСЛЕ установки
// DTLS/transport соединения. Пока один здоровый воркер запрашивает конфиг,
// остальные подключённые воркеры группы ждут завершения (чтобы SEND AUTH ушёл
// строго после привязки deviceID на сервере), а при сбое мгновенно подхватывают
// запрос на другом соединении. Зависший на мёртвом TURN-релее воркер слот не держит.
type configCoordinator struct {
	mu       sync.Mutex
	needed   bool
	inFlight bool
	done     bool
	ch       chan struct{}
}

func newConfigCoordinator(needed bool) *configCoordinator {
	return &configCoordinator{
		needed: needed,
		done:   !needed,
	}
}

func (c *configCoordinator) acquireRole(ctx context.Context) (bool, error) {
	if c == nil {
		return false, nil
	}
	for {
		c.mu.Lock()
		if c.done || !c.needed {
			c.mu.Unlock()
			return false, nil
		}
		if !c.inFlight {
			c.inFlight = true
			c.ch = make(chan struct{})
			c.mu.Unlock()
			return true, nil
		}
		waitCh := c.ch
		c.mu.Unlock()

		select {
		case <-waitCh:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

func (c *configCoordinator) complete(delivered bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if delivered {
		c.done = true
	}
	c.inFlight = false
	if c.ch != nil {
		close(c.ch)
		c.ch = nil
	}
	c.mu.Unlock()
}

func (c *configCoordinator) isDone() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	return done
}

// WorkerGroup:
// Запускает 9 потоков с одними кредами. Ротации нет — работает до смерти воркеров.
func WorkerGroup(
	ctx context.Context,
	groupID int,
	hashIndex int,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	pauseFlag *int32,
	deviceID, password string,
	stats *Stats,
	waitReady <-chan struct{},
	signalReady chan<- struct{},
) {
	// Каскадный запуск: ждем свою очередь
	if waitReady != nil {
		log.Printf(tr("[GROUP #%d] Waiting for previous group to start", "[ГРУППА #%d] Жду запуска предыдущей группы"), groupID)
		select {
		case <-waitReady:
		case <-ctx.Done():
			return
		}
	}

	var cfgCoord *configCoordinator
	cfgCoord = newConfigCoordinator(getConfig)
	_ = cfgCoord // always initialized; Wait/Claim coordinated post-handshake in RunSession

	// Doze-mode пауза
	for atomic.LoadInt32(pauseFlag) != 0 {
		if ctx.Err() != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}

	hash := tp.Hashes[hashIndex%len(tp.Hashes)]
	shortHash := hash
	if len(shortHash) > 8 {
		shortHash = shortHash[:8]
	}
	log.Printf(tr("[GROUP #%d] Requesting creds (hash %s…)", "[ГРУППА #%d] Запрашиваю креды (хеш %s…)"), groupID, shortHash)

	credStreamID := groupID * 100
	user, pass, turnURLs, err := GetCreds(ctx, hash, credStreamID)
	var creds *Credentials
	if err == nil {
		creds = &Credentials{User: user, Pass: pass, TurnURLs: turnURLs, CacheStreamID: credStreamID}
		if tp.OnTurnURLs != nil {
			tp.OnTurnURLs(turnURLs)
		}
	} else {
		log.Printf(tr("[GROUP #%d] Creds error: %v", "[ГРУППА #%d] Ошибка кредов: %v"), groupID, err)
		markDiagCredsFailed()
		return
	}

	log.Printf(tr("[GROUP #%d] Creds OK, TURN %s, workers: %d", "[ГРУППА #%d] Креды OK, TURN %s, воркеров: %d"), groupID, strings.Join(creds.TurnURLs, ", "), len(workerIDs))
	markDiagCredsReady()

	var wg sync.WaitGroup
	var credsMu sync.RWMutex
	var refreshMu sync.Mutex
	var lastCredRefresh atomic.Int64

	refreshCreds := func(reason string) bool {
		refreshMu.Lock()
		defer refreshMu.Unlock()

		now := time.Now().Unix()
		last := lastCredRefresh.Load()
		if last > 0 && now-last < 15 {
			log.Printf(tr("[TURN] Creds refreshed %ds ago, skipping (%s)", "[TURN] Креды обновлялись %d с назад, пропускаю (%s)"), now-last, reason)
			return true
		}

		getStreamCache(credStreamID).invalidate(credStreamID)
		if getVkAuthMode() == "account" {
			invalidateInjectedTurnCreds(hash)
		}
		u, p, urls, refreshErr := GetCreds(ctx, hash, credStreamID)
		if refreshErr != nil {
			log.Printf(tr("[TURN] Failed to refresh creds after %s: %v", "[TURN] Не удалось обновить креды после %s: %v"), reason, refreshErr)
			return false
		}

		credsMu.Lock()
		creds = &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID}
		credsMu.Unlock()
		if tp.OnTurnURLs != nil {
			tp.OnTurnURLs(urls)
		}
		lastCredRefresh.Store(time.Now().Unix())
		log.Printf(tr("[TURN] Creds refreshed after %s, TURN %s", "[TURN] Креды обновлены после %s, TURN %s"), reason, strings.Join(urls, ", "))
		return true
	}

	// Сигнализируем следующей группе, что мы успешно запустились (креды получены + фора)
	if signalReady != nil {
		go func() {
			delayMs := 500 + rand.Intn(250)
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
			close(signalReady)
			log.Printf(tr("[GROUP #%d] Started, launching next", "[ГРУППА #%d] Запущена, стартует следующая"), groupID)
		}()
	}

	// Общий rate-limit на TURN Allocate по всей группе: не более одной новой
	// аллокации за тик, независимо от того, сколько воркеров сейчас готовы
	// её выполнить (стартовый stagger — отдельная вещь, см. workerDelay ниже —
	// он размазывает старт горутин, но не сами ретраи Allocate внутри уже
	// запущенных). Без этого на нестабильной сети несколько воркеров всё
	// равно накладываются друг на друга и вместе выжигают VK-квоту (error
	// 486) быстрее, чем должны. См. RunSession(allocateGate) в session.go и
	// комментарий там про free-turn-proxy — тот же приём.
	allocateTicker := time.NewTicker(allocateGateInterval)
	defer allocateTicker.Stop()

	for i, wid := range workerIDs {
		wg.Add(1)

		workerDelay := time.Duration(i) * 75 * time.Millisecond

		go func(wid int, delay time.Duration) {
			defer wg.Done()
			DebugLogf("[WORKER #%d] spawned (group=%d, hash=%s..., peer=%s, startDelay=%v)", wid, groupID, shortHash, peer, delay)

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
			}

			shouldGetConfig := getConfig
			attempt := 0
			quotaStreak := 0   // сколько раз подряд VK ответил «квота исчерпана»
			timeoutStreak := 0 // сколько раз подряд истекло время ожидания TURN/DTLS/конфига

			for {
				if ctx.Err() != nil {
					return
				}

				var cc chan<- string
				if shouldGetConfig {
					cc = configCh
				}

				credsMu.RLock()
				credsSnapshot := *creds
				credsSnapshot.TurnURLs = cloneStringSlice(creds.TurnURLs)
				credsMu.RUnlock()

				if attempt > 0 {
					DebugLogf("[WORKER #%d] Rotating TURN attempt=%d (turnOffset=%d, configDone=%v)", wid, attempt, attempt, cfgCoord.isDone())
				}
				sessStarted := time.Now()
				configDelivered, sessErr := RunSession(ctx, tp, peer, d, localPort,
					cfgCoord, cc, wid, attempt, &credsSnapshot, deviceID, password, stats, allocateTicker.C)

				quotaRetry := false
				fastRetry := false
				if configDelivered {
					timeoutStreak = 0
				}

				if sessErr != nil {
					if ctx.Err() != nil {
						return
					}
					errStr := sessErr.Error()
					errStrLower := strings.ToLower(errStr)
					fastRetry = strings.Contains(errStrLower, "broken pipe") ||
						strings.Contains(errStrLower, "connection reset by peer") ||
						strings.Contains(errStrLower, "unexpected eof")

					turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&
						strings.Contains(errStrLower, "attribute not found")
					isTurnQuota := strings.Contains(errStrLower, "quota") || strings.Contains(errStrLower, "квота") || strings.Contains(errStr, "486")
					quotaRetry = isTurnQuota
					turnCredRefreshNeeded := !isTurnQuota && (turnAllocAttrMissing ||
						strings.Contains(errStrLower, "turn allocate auth") ||
						strings.Contains(errStrLower, "invalid credential") ||
						strings.Contains(errStrLower, "stale nonce") ||
						strings.Contains(errStrLower, "allocation mismatch") ||
						strings.Contains(errStrLower, "error 508"))

					if hint := workerErrorHint(sessErr); hint != "" {
						errStr += " | " + hint
					} else if strings.Contains(errStrLower, "rate limit") ||
						strings.Contains(errStrLower, "flood control") ||
						strings.Contains(errStrLower, "ip mismatch") ||
						strings.Contains(errStrLower, "error 29") {
						errStr += tr(" (VK rate/policy error)", " (ошибка со стороны ВК)")
					}

					if strings.Contains(errStr, "хеш мёртв") ||
						strings.Contains(errStrLower, "call link dead") ||
						strings.Contains(errStr, "FATAL_AUTH") {
						log.Printf(tr("[WORKER #%d] Fatal error: %s", "[ВОРКЕР #%d] Фатальная ошибка: %s"), wid, errStr)
						VerboseErrorf("[WORKER #%d] died permanently (group=%d, alive=%s): %s", wid, groupID, time.Since(sessStarted).Round(time.Millisecond), errStr)
						return
					}

					isConnTimeout := strings.Contains(errStrLower, "wrap_auth_timeout") ||
						strings.Contains(errStrLower, "config_timeout") ||
						strings.Contains(errStrLower, "i/o timeout") ||
						strings.Contains(errStrLower, "deadline")

					attempt++
					if isTurnQuota {
						quotaStreak++
						timeoutStreak = 0
						log.Printf(tr("[WORKER #%d] [TURN] Relay quota reached (%dx in a row), retrying in %v: %s", "[ВОРКЕР #%d] [TURN] Квота relay исчерпана (%d-й раз подряд), повтор через %v: %s"), wid, quotaStreak, quotaRetryDelay(quotaStreak).Truncate(time.Second), errStr)
						// Повторный отказ: на этих кредах слотов нет — берём
						// свежие (у них своя квота). В режиме аккаунта VK креды
						// выдаёт приложение через авторизацию — его не дёргаем.
						if quotaStreak >= 2 && getVkAuthMode() != "account" {
							refreshCreds("TURN quota")
						}
					} else if turnAllocAttrMissing {
						timeoutStreak = 0
						log.Printf(tr("[WORKER #%d] [TURN] Allocate incomplete response, refreshing TURN creds and retrying (attempt %d): %s", "[ВОРКЕР #%d] [TURN] Allocate вернул неполный ответ, обновляем TURN-креды и повторяем (попытка %d): %s"), wid, attempt, errStr)
						refreshCreds("TURN Allocate attribute-not-found")
					} else if turnCredRefreshNeeded {
						timeoutStreak = 0
						log.Printf(tr("[WORKER #%d] [TURN] Allocation/credential error, refreshing TURN creds and retrying (attempt %d): %s", "[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s"), wid, attempt, errStr)
						refreshCreds("TURN allocation error")
					} else if isConnTimeout {
						timeoutStreak++
						log.Printf(tr("[WORKER #%d] Error (attempt %d): %s", "[ВОРКЕР #%d] Ошибка (попытка %d): %s"), wid, attempt, errStr)
						relayCount := len(credsSnapshot.TurnURLs)
						if relayCount < 2 {
							relayCount = 2
						}
						if len(tp.Hosts) == 0 && timeoutStreak >= relayCount && getVkAuthMode() != "account" {
							log.Printf(tr("[WORKER #%d] [TURN] Timed out across all (%d) relays — refreshing TURN creds", "[ВОРКЕР #%d] [TURN] Таймауты на всех (%d) relay подряд — запрашиваем свежие TURN-креды"), wid, timeoutStreak)
							refreshCreds("repeated TURN/handshake timeout")
							timeoutStreak = 0
						}
					} else {
						timeoutStreak = 0
						log.Printf(tr("[WORKER #%d] Error (attempt %d): %s", "[ВОРКЕР #%d] Ошибка (попытка %d): %s"), wid, attempt, errStr)
					}

					// Если ошибка STUN (credentials invalid), воркер не сможет переподключиться. Завершаем.
					isStunDeath := strings.Contains(errStrLower, "error 29") ||
						strings.Contains(errStrLower, "cannot create socket")

					if isStunDeath {
						log.Printf(tr("[WORKER #%d] Unrecoverable TURN/STUN error, exiting: %s", "[ВОРКЕР #%d] Невосстановимая TURN/STUN ошибка, завершение: %s"), wid, errStr)
						VerboseErrorf("[WORKER #%d] died permanently on STUN/TURN error (alive=%s): %s", wid, time.Since(sessStarted).Round(time.Millisecond), errStr)
						return
					}
				}

				if ctx.Err() != nil {
					DebugLogf("[WORKER #%d] stopping on context cancel: %v", wid, ctx.Err())
					return
				}

				// Поток поработал и упал — это новый сбой, а не серия неудач.
				if time.Since(sessStarted) > 60*time.Second {
					attempt = 1
					timeoutStreak = 0
				}
				if !quotaRetry {
					quotaStreak = 0
				}
				retryDelay := workerRetryDelay(attempt)
				if quotaRetry {
					retryDelay = quotaRetryDelay(quotaStreak)
				} else if shouldGetConfig && !cfgCoord.isDone() && attempt == 1 {
					retryDelay = 250*time.Millisecond + time.Duration(rand.Intn(250))*time.Millisecond
				} else if fastRetry {
					retryDelay = time.Duration(1+rand.Intn(3)) * time.Second
				}
				if sessErr != nil {
					VerboseErrorf("[WORKER #%d] died after %s (err=%v) — restarting in %s (attempt=%d, quotaStreak=%d, fastRetry=%v)", wid, time.Since(sessStarted).Round(time.Millisecond), sessErr, retryDelay.Round(time.Millisecond), attempt, quotaStreak, fastRetry)
				} else {
					VerboseWarnf("[WORKER #%d] exited cleanly after %s — restarting in %s (attempt=%d)", wid, time.Since(sessStarted).Round(time.Millisecond), retryDelay.Round(time.Millisecond), attempt)
				}
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return
				}
			}
		}(wid, workerDelay)
	}

	wg.Wait()
	log.Printf(tr("[GROUP #%d] All workers stopped", "[ГРУППА #%d] Все воркеры остановлены"), groupID)
}

// ParseHashes — парсит строку хешей
func ParseHashes(raw string) []string {
	var result []string
	seen := make(map[string]struct{})
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		h = normalizeVKJoinHash(h)
		if h != "" {
			if _, exists := seen[h]; exists {
				continue
			}
			seen[h] = struct{}{}
			result = append(result, h)
		}
	}
	return result
}

func normalizeVKJoinHash(input string) string {
	s := strings.Trim(strings.TrimSpace(input), "<>\"'")
	if s == "" {
		return ""
	}

	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ""
	}

	if idx := strings.IndexAny(s, "?#/"); idx != -1 {
		s = s[:idx]
	}
	return strings.Trim(strings.TrimSpace(s), "/")
}

// TurnParams — конфигурация TURN
type TurnParams struct {
	// Hosts: свои TURN-адреса (-turn), заменяют хост VK по кругу между
	// сессиями — см. selectTurnTarget.
	Hosts    []string
	Port     string
	Hashes   []string
	WrapKey  []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode string // "audio" or "video" — RTP masking mode
	// NoDTLS: пропустить DTLS и идти RTP-obfs AEAD напрямую поверх TURN relay.
	// Требует сервер, который умеет принимать прямые (без DTLS) сессии на
	// отдельном порту/слушателе — см. server/main.go -listen-direct.
	NoDTLS bool
	// RawMode: raw-IP без WireGuard (см. server/main.go -listen-raw, handleConnRaw).
	// Подразумевает NoDTLS — сервер на -listen-raw DTLS не понимает.
	RawMode bool
	// Transport: как подключаться к TURN-relay VK — udp или tcp (см.
	// turn_endpoint.go). На некоторых сетях (замечено на Ростелекоме) UDP до
	// TURN душится провайдером агрессивнее, чем TCP на тот же relay.
	Transport  string
	OnTurnURLs func([]string)
}

// Credentials — учетные данные TURN
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}
