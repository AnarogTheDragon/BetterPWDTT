package core

import "strings"

// workerErrorHint возвращает короткую подсказку для пользователя по тексту ошибки воркера.
func workerErrorHint(err error) string {
	if err == nil {
		return ""
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "wrap_auth_timeout"):
		return tr("server did not answer WRAP/DTLS — verify password, IP/port, and running wdtt-server", "сервер не ответил на WRAP/DTLS — проверьте пароль, IP/порт и что wdtt-server запущен")
	case strings.Contains(text, "config_timeout"):
		return tr("server did not reply to config request — check selected port/mode (DTLS/Direct/Raw) and password", "сервер не ответил на запрос конфига — проверьте выбранный порт/режим (DTLS/Direct/Raw) и пароль")
	case strings.Contains(text, "config_not_ready"):
		return tr("server has not assigned config yet (NOCONF) — retrying", "сервер ещё не выдал конфиг туннеля (NOCONF) — повторяем запрос")
	case strings.Contains(text, "context canceled"):
		return tr("connection interrupted before handshake — server unreachable, UDP filtered, or network changed", "соединение прервано до handshake — часто сервер недоступен, UDP режет оператор или сменилась сеть")
	case strings.Contains(text, "context deadline exceeded"):
		return tr("handshake timeout — server not responding, check VPS, firewall, and WRAP password", "таймаут handshake — сервер не отвечает, проверьте VPS, файрвол и пароль WRAP")
	case strings.Contains(text, "deadline exceeded") || strings.Contains(text, "timeout") || strings.Contains(text, "i/o timeout"):
		return tr("timeout — server did not respond, check VPS availability and password", "таймаут — сервер не отвечает, проверьте доступность VPS и пароль")
	case strings.Contains(text, "connection refused"):
		return tr("connection refused — verify IP, port, and that wdtt-server is running", "сервер отклонил подключение — проверьте IP, порт DTLS и что wdtt-server запущен")
	case strings.Contains(text, "connection reset"):
		return tr("connection reset — check WRAP password or server restart", "сервер сбросил соединение — возможен неверный пароль WRAP или перезапуск сервера")
	case strings.Contains(text, "no route") || strings.Contains(text, "network is unreachable"):
		return tr("no route to host — check internet or disable conflicting VPNs/proxies", "нет маршрута до сервера — проверьте интернет; отключите другие VPN/прокси")
	case strings.Contains(text, "lookup") || strings.Contains(text, "no such host"):
		return tr("DNS resolution failed — switch DNS in Settings", "DNS не резолвит адрес — смените DNS в ⚙️ → Сеть")
	case strings.Contains(text, "turn квота") || strings.Contains(text, "turn quota") || strings.Contains(text, "quota") || strings.Contains(text, "486"):
		return tr("VK TURN allocation quota reached — reduce workers or rotate VK hash/account", "VK исчерпал TURN-слоты — уменьшите потоки или смените VK-хеш/аккаунт")
	case strings.Contains(text, "turn allocate"):
		return tr("TURN relay error — VK may block UDP or require captcha", "ошибка TURN relay — VK может резать UDP; попробуйте другой хеш или режим капчи")
	case strings.Contains(text, "rate limit") || strings.Contains(text, "flood") || strings.Contains(text, "error 29"):
		return tr("VK temporary rate limit — wait or switch IP/hash", "VK временно ограничил запросы — подождите или смените IP/хеш")
	case strings.Contains(text, "rtp aead") || strings.Contains(text, "auth failed") || strings.Contains(text, "tag mismatch"):
		return tr("WRAP/RTP auth error — wrong password or incompatible server version", "ошибка WRAP/RTP — неверный пароль или несовместимая версия сервера")
	case strings.Contains(text, "fatal_auth") || strings.Contains(text, "неверный пароль") || strings.Contains(text, "invalid connection password"):
		return tr("invalid connection password or expired credentials", "неверный пароль подключения или истёк срок действия")
	case strings.Contains(text, "cannot create socket"):
		return tr("failed to create UDP socket — OS restriction or no network", "не удалось открыть UDP-сокет — ограничение прошивки или нет сети")
	default:
		return ""
	}
}
