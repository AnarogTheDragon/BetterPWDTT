package core

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultConfigTimeout = 45 * time.Second
	directConfigTimeout  = 4500 * time.Millisecond
	directConfigRetry    = 1500 * time.Millisecond
)

func checkConfigDenied(resp string) error {
	if !strings.HasPrefix(resp, "DENIED:") {
		return nil
	}
	reason := strings.TrimPrefix(resp, "DENIED:")
	switch reason {
	case "wrong_password":
		return fmt.Errorf("FATAL_AUTH: %s", tr("invalid connection password", "неверный пароль подключения"))
	case "expired":
		return fmt.Errorf("FATAL_AUTH: %s", tr("connection password has expired", "срок действия пароля истёк"))
	case "device_mismatch":
		return fmt.Errorf("FATAL_AUTH: %s", tr("password is bound to another device / device limit reached", "пароль привязан к другому устройству"))
	default:
		return fmt.Errorf("FATAL_AUTH: "+tr("access denied (%s)", "доступ запрещён (%s)"), reason)
	}
}

func isNetTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, os.ErrDeadlineExceeded)
}

func requestConfigPayload(
	conn net.Conn,
	payload string,
	totalTimeout, retryInterval time.Duration,
	reqLabel, respLabel string,
) (string, error) {
	if totalTimeout <= 0 {
		totalTimeout = defaultConfigTimeout
	}
	deadline := time.Now().Add(totalTimeout)
	b := make([]byte, 4096)
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	for attempt := 1; ; attempt++ {
		if _, err := conn.Write([]byte(payload)); err != nil {
			return "", fmt.Errorf(trf("send %s: %%w", "отправка %s: %%w", reqLabel), err)
		}

		readUntil := deadline
		if retryInterval > 0 && retryInterval < totalTimeout {
			step := time.Now().Add(retryInterval)
			if step.Before(readUntil) {
				readUntil = step
			}
		}
		if err := conn.SetReadDeadline(readUntil); err != nil {
			return "", fmt.Errorf(tr("set read deadline: %w", "установка дедлайна: %w"), err)
		}

		n, err := conn.Read(b)
		if err == nil {
			return string(b[:n]), nil
		}

		if isNetTimeoutErr(err) {
			if retryInterval > 0 && time.Now().Before(deadline) {
				DebugLogf("[CONFIG] %s timeout on attempt #%d, retransmitting", reqLabel, attempt)
				continue
			}
			return "", fmt.Errorf("CONFIG_TIMEOUT: "+trf("reading %s reply: %%w", "чтение ответа %s: %%w", respLabel), err)
		}
		return "", fmt.Errorf(trf("reading %s reply: %%w", "чтение ответа %s: %%w", respLabel), err)
	}
}

func requestConfigWithOptions(
	conn net.Conn,
	localPort, deviceID, password string,
	totalTimeout, retryInterval time.Duration,
) (string, error) {
	payload := fmt.Sprintf("GETCONF:%s|%s|%s", localPort, deviceID, password)
	resp, err := requestConfigPayload(conn, payload, totalTimeout, retryInterval, "GETCONF", tr("config", "конфига"))
	if err != nil {
		return "", err
	}
	if resp == "NOCONF" {
		return "", nil
	}
	if deniedErr := checkConfigDenied(resp); deniedErr != nil {
		return "", deniedErr
	}
	return resp, nil
}

// RequestConfig запрашивает WireGuard конфиг через DTLS-соединение.
func RequestConfig(conn net.Conn, localPort, deviceID, password string) (string, error) {
	return requestConfigWithOptions(conn, localPort, deviceID, password, defaultConfigTimeout, 0)
}

// RequestConfigDirect запрашивает WireGuard конфиг поверх прямого RTP-obfs UDP-канала
// с короткими повторами (без DTLS потеря одного датаграмма иначе вешала бы ожидание на 45с).
func RequestConfigDirect(conn net.Conn, localPort, deviceID, password string) (string, error) {
	return requestConfigWithOptions(conn, localPort, deviceID, password, directConfigTimeout, directConfigRetry)
}

// SendAuth отправляет команду авторизации, чтобы сервер мог связать соединение с устройством
func SendAuth(conn net.Conn, deviceID, password string) error {
	payload := fmt.Sprintf("AUTH:%s|%s", deviceID, password)
	if _, err := conn.Write([]byte(payload)); err != nil {
		return fmt.Errorf(tr("send AUTH: %w", "отправка AUTH: %w"), err)
	}

	return nil
}

func parseRawConfigReply(resp string) (ip, dnsCSV string, mtu int, err error) {
	if resp == "NOCONF" {
		return "", "", 0, nil
	}
	if deniedErr := checkConfigDenied(resp); deniedErr != nil {
		return "", "", 0, deniedErr
	}
	if !strings.HasPrefix(resp, "RAWCONF:") {
		return "", "", 0, fmt.Errorf(tr("unexpected RAWCONF reply: %q", "неожиданный ответ RAWCONF: %q"), resp)
	}

	parts := strings.Split(strings.TrimPrefix(resp, "RAWCONF:"), "|")
	if len(parts) != 3 {
		return "", "", 0, fmt.Errorf(tr("invalid RAWCONF format: %q", "некорректный формат RAWCONF: %q"), resp)
	}
	mtuVal, convErr := strconv.Atoi(strings.TrimSpace(parts[2]))
	if convErr != nil {
		return "", "", 0, fmt.Errorf(tr("invalid MTU in RAWCONF: %q", "некорректный MTU в RAWCONF: %q"), parts[2])
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), mtuVal, nil
}

func requestRawConfigWithOptions(
	conn net.Conn,
	deviceID, password string,
	totalTimeout, retryInterval time.Duration,
) (ip, dnsCSV string, mtu int, err error) {
	payload := fmt.Sprintf("GETCONF_RAW:%s|%s", deviceID, password)
	resp, err := requestConfigPayload(conn, payload, totalTimeout, retryInterval, "GETCONF_RAW", "RAWCONF")
	if err != nil {
		return "", "", 0, err
	}
	return parseRawConfigReply(resp)
}

// RequestRawConfig запрашивает у сервера конфигурацию для raw-IP режима
// (без WireGuard) — сервер отвечает "RAWCONF:ip|dns|mtu" (см. server/raw.go
// handleConnRaw). ip пусто на первый вызов, если сервер ещё не назначил его.
func RequestRawConfig(conn net.Conn, deviceID, password string) (ip, dnsCSV string, mtu int, err error) {
	return requestRawConfigWithOptions(conn, deviceID, password, defaultConfigTimeout, 0)
}

// RequestRawConfigDirect запрашивает RAW-IP конфиг поверх прямого RTP-obfs UDP-канала
// с повторами при потере датаграмм и быстрым таймаутом для ротации TURN/порта.
func RequestRawConfigDirect(conn net.Conn, deviceID, password string) (ip, dnsCSV string, mtu int, err error) {
	return requestRawConfigWithOptions(conn, deviceID, password, directConfigTimeout, directConfigRetry)
}
