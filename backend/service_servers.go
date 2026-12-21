package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"betterpwdtt/backend/deployassets"
	"betterpwdtt/core"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// ManagedServer represents a VPS managed via SSH deploy + HTTPS Admin API.
type ManagedServer struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	IP                 string `json:"ip"`
	SSHPort            string `json:"sshPort"`
	SSHLogin           string `json:"sshLogin"`
	SSHUseKey          bool   `json:"sshUseKey"`
	SSHPassword        string `json:"sshPassword"`
	SSHPrivateKey      string `json:"sshPrivateKey"`
	SSHKeyPassphrase   string `json:"sshKeyPassphrase"`
	KnownHostKeyFP     string `json:"knownHostKeyFp"`
	AdminPassword      string `json:"adminPassword"`
	AdminAPIToken      string `json:"adminApiToken"`
	AdminCertPin       string `json:"adminCertPin"`
	AdminPort          int    `json:"adminPort"`
	AdminID            string `json:"adminId"`
	BotToken           string `json:"botToken"`
	ManualPortsEnabled bool   `json:"manualPortsEnabled"`
	DTLSPort           int    `json:"dtlsPort"`
	WGPort             int    `json:"wgPort"`
	DirectPort         int    `json:"directPort"`
	RawPort            int    `json:"rawPort"`
	DNS1               string `json:"dns1"`
	DNS2               string `json:"dns2"`
	Workers            int    `json:"workers"`
	HashList           string `json:"hashList"`
	LastDeployStatus   string `json:"lastDeployStatus"`
	LastDeployAt       int64  `json:"lastDeployAt"`
	UpdatedAt          int64  `json:"updatedAt"`
}

// AdminPasswordRecord mirrors /admin/passwords response objects from qwdtt server.
type AdminPasswordRecord struct {
	Password      string   `json:"password"`
	Label         string   `json:"label"`
	VkHash        string   `json:"vkHash"`
	Ports         string   `json:"ports"`
	MaxDevices    int      `json:"maxDevices"`
	DeviceIDs     []string `json:"deviceIds"`
	ExpiresAt     int64    `json:"expiresAt"`
	IsDeactivated bool     `json:"isDeactivated"`
	DownBytes     int64    `json:"downBytes"`
	UpBytes       int64    `json:"upBytes"`
	ActiveDevices int      `json:"activeDevices"`
	DiagKey       string   `json:"diagKey"`
	RawPort       int      `json:"rawPort"`
	DirectPort    int      `json:"directPort"`
}

// ShareLinksResult holds generated import/share formats for a server password.
type ShareLinksResult struct {
	QwdttURI string `json:"qwdttUri"`
	WdttURI  string `json:"wdttUri"`
	ConfJSON string `json:"confJson"`
}

// ServerSSHStatus reports health check telemetry collected over SSH.
type ServerSSHStatus struct {
	Reachable       bool   `json:"reachable"`
	Arch            string `json:"arch"`
	ServiceActive   bool   `json:"serviceActive"`
	ServiceStatus   string `json:"serviceStatus"`
	BinaryInstalled bool   `json:"binaryInstalled"`
	TunInterfaceUp  bool   `json:"tunInterfaceUp"`
	AdminPin        string `json:"adminPin"`
	PasswordCount   int    `json:"passwordCount"`
	ListeningSummary string `json:"listeningSummary"`
	Error           string `json:"error,omitempty"`
}

// DeployProgressEvent is streamed to frontend during deploy/uninstall/multi-deploy.
type DeployProgressEvent struct {
	ServerID    string  `json:"serverId"`
	Progress    float64 `json:"progress"`
	Step        string  `json:"step"`
	Status      string  `json:"status"` // "running" | "success" | "error" | "cancelled"
	Error       string  `json:"error,omitempty"`
	SuggestedIP string  `json:"suggestedIp,omitempty"`
}

// ServerPreflightResult summarizes DNS (system vs encrypted DoH) and TCP reachability checks
// before or during SSH VPS deployment from networks with DNS interception or IP/port blocking.
type ServerPreflightResult struct {
	Host           string   `json:"host"`
	Port           string   `json:"port"`
	IsIP           bool     `json:"isIp"`
	SystemIPs      []string `json:"systemIps"`
	SystemDNSErr   string   `json:"systemDnsErr,omitempty"`
	DoHIPs         []string `json:"dohIps"`
	DoHDNSErr      string   `json:"dohDnsErr,omitempty"`
	DoHProvider    string   `json:"dohProvider,omitempty"`
	DNSIntercepted bool     `json:"dnsIntercepted"`
	TCPReachable   bool     `json:"tcpReachable"`
	TCPLatencyMs   int64    `json:"tcpLatencyMs"`
	TCPErr         string   `json:"tcpErr,omitempty"`
	Diagnosis      string   `json:"diagnosis"` // "ok" | "dns_blocked" | "dns_not_found" | "ip_blocked_or_timeout" | "port_refused" | "connection_reset" | "invalid_host"
	SuggestedIP    string   `json:"suggestedIp,omitempty"`
	Warning        string   `json:"warning,omitempty"`
}

// ServersService manages VPS inventory, SSH/SFTP deployment, health checks, and Admin HTTPS API calls.
type ServersService struct {
	mu       sync.Mutex
	settings *SettingsService
	profiles *ProfilesService
	servers  []ManagedServer
	loaded   bool

	deployMu     sync.Mutex
	deployActive bool
	activeClient *ssh.Client
	deployCancel context.CancelFunc
}

func NewServersService(settings *SettingsService, profiles *ProfilesService) *ServersService {
	return &ServersService{
		settings: settings,
		profiles: profiles,
	}
}

func serversFilePath() string {
	return filepath.Join(ConfigDir(), "servers.json")
}

func protectServer(m ManagedServer) ManagedServer {
	enc := func(s string) string {
		if s == "" {
			return ""
		}
		if out, err := ProtectString(s); err == nil {
			return out
		}
		return s
	}
	m.SSHPassword = enc(m.SSHPassword)
	m.SSHPrivateKey = enc(m.SSHPrivateKey)
	m.SSHKeyPassphrase = enc(m.SSHKeyPassphrase)
	m.AdminPassword = enc(m.AdminPassword)
	m.AdminAPIToken = enc(m.AdminAPIToken)
	m.BotToken = enc(m.BotToken)
	return m
}

func unprotectServer(m ManagedServer) ManagedServer {
	dec := func(s string) string {
		if s == "" {
			return ""
		}
		if out, err := UnprotectString(s); err == nil {
			return out
		}
		return s
	}
	m.SSHPassword = dec(m.SSHPassword)
	m.SSHPrivateKey = dec(m.SSHPrivateKey)
	m.SSHKeyPassphrase = dec(m.SSHKeyPassphrase)
	m.AdminPassword = dec(m.AdminPassword)
	m.AdminAPIToken = dec(m.AdminAPIToken)
	m.BotToken = dec(m.BotToken)
	return m
}

func (s *ServersService) ensureLoadedLocked() {
	if s.loaded {
		return
	}
	raw, err := os.ReadFile(serversFilePath())
	if err == nil {
		var list []ManagedServer
		if json.Unmarshal(raw, &list) == nil {
			for i := range list {
				list[i] = unprotectServer(list[i])
			}
			s.servers = list
		}
	}
	s.loaded = true
	AppLog("INFO", appTrf("[SERVERS] Loaded %d managed server(s)", "[SERVERS] Загружено серверов: %d", len(s.servers)))
}

func (s *ServersService) persistLocked() error {
	disk := make([]ManagedServer, len(s.servers))
	for i, srv := range s.servers {
		disk[i] = protectServer(srv)
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(serversFilePath(), data, 0o600)
}

func normalizeServer(m ManagedServer) ManagedServer {
	if strings.TrimSpace(m.ID) == "" {
		m.ID = newID()
	}
	m.IP = strings.TrimSpace(m.IP)
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" {
		m.Name = m.IP
	}
	if strings.TrimSpace(m.SSHPort) == "" {
		m.SSHPort = "22"
	}
	if strings.TrimSpace(m.SSHLogin) == "" {
		m.SSHLogin = "root"
	}
	if m.DTLSPort <= 0 {
		m.DTLSPort = 56000
	}
	if m.WGPort <= 0 {
		m.WGPort = 56001
	}
	if m.AdminPort <= 0 {
		m.AdminPort = 56002
	}
	if strings.TrimSpace(m.DNS1) == "" {
		m.DNS1 = "1.1.1.1"
	}
	if strings.TrimSpace(m.DNS2) == "" {
		m.DNS2 = "1.0.0.1"
	}
	if m.Workers <= 0 {
		m.Workers = 4
	}
	m.UpdatedAt = time.Now().Unix()
	return m
}

func (s *ServersService) ListServers() []ManagedServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	return append([]ManagedServer(nil), s.servers...)
}

func (s *ServersService) GetServer(id string) (ManagedServer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureLoadedLocked()
	for _, srv := range s.servers {
		if srv.ID == id {
			return srv, true
		}
	}
	return ManagedServer{}, false
}

func (s *ServersService) SaveServer(m ManagedServer) (ManagedServer, error) {
	m = normalizeServer(m)
	if m.IP == "" {
		return ManagedServer{}, errors.New("server IP/host is required")
	}
	s.mu.Lock()
	s.ensureLoadedLocked()
	found := false
	for i := range s.servers {
		if s.servers[i].ID == m.ID {
			if m.AdminAPIToken == "" {
				m.AdminAPIToken = s.servers[i].AdminAPIToken
			}
			if m.AdminCertPin == "" {
				m.AdminCertPin = s.servers[i].AdminCertPin
			}
			if m.KnownHostKeyFP == "" {
				m.KnownHostKeyFP = s.servers[i].KnownHostKeyFP
			}
			s.servers[i] = m
			found = true
			break
		}
	}
	if !found {
		if m.AdminAPIToken == "" {
			m.AdminAPIToken = generateRandomToken(32)
		}
		s.servers = append(s.servers, m)
	}
	err := s.persistLocked()
	s.mu.Unlock()
	if err == nil {
		AppLog("INFO", appTrf("[SERVERS] Saved server %q (%s:%s)", "[SERVERS] Сохранён сервер %q (%s:%s)", m.Name, m.IP, m.SSHPort))
		emitEvent("servers:changed", s.ListServers())
	}
	return m, err
}

func (s *ServersService) DeleteServer(id string) error {
	s.mu.Lock()
	s.ensureLoadedLocked()
	var deletedName string
	next := make([]ManagedServer, 0, len(s.servers))
	for _, srv := range s.servers {
		if srv.ID != id {
			next = append(next, srv)
		} else {
			deletedName = srv.Name
		}
	}
	s.servers = next
	err := s.persistLocked()
	s.mu.Unlock()
	if err == nil {
		AppLog("INFO", appTrf("[SERVERS] Deleted server %q (id=%s)", "[SERVERS] Удалён сервер %q (id=%s)", deletedName, id))
		emitEvent("servers:changed", s.ListServers())
	}
	return err
}

func (s *ServersService) ResetHostKeyFingerprint(id string) error {
	s.mu.Lock()
	s.ensureLoadedLocked()
	changed := false
	for i := range s.servers {
		if s.servers[i].ID == id {
			s.servers[i].KnownHostKeyFP = ""
			changed = true
			break
		}
	}
	var err error
	if changed {
		err = s.persistLocked()
	}
	s.mu.Unlock()
	if err == nil && changed {
		emitEvent("servers:changed", s.ListServers())
	}
	return err
}

func generateRandomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func generateMainPassword() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func (s *ServersService) updateKnownHostKeyFP(serverID, fp string) {
	s.mu.Lock()
	s.ensureLoadedLocked()
	for i := range s.servers {
		if s.servers[i].ID == serverID {
			s.servers[i].KnownHostKeyFP = fp
			_ = s.persistLocked()
			break
		}
	}
	s.mu.Unlock()
}

func (m ManagedServer) effectiveSudoPass() string {
	if m.SSHPassword != "" {
		return m.SSHPassword
	}
	return m.SSHKeyPassphrase
}

var (
	lookupSystemHostIPv4Fn = func(ctx context.Context, host string) ([]string, error) {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		var ips []string
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil {
				s := v4.String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IPv4 A records for %s", host)
		}
		return ips, nil
	}
	lookupDoHHostIPv4Fn = core.ResolveHostViaDoH
	dialTCPProbeFn      = func(ctx context.Context, addr string) (int64, error) {
		t0 := time.Now()
		d := net.Dialer{Timeout: 5 * time.Second}
		conn, err := d.DialContext(ctx, "tcp4", addr)
		if err != nil {
			return 0, err
		}
		_ = conn.Close()
		return time.Since(t0).Milliseconds(), nil
	}
)

func classifyTCPDialFailure(err error) string {
	if err == nil {
		return "ok"
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "refused"):
		return "port_refused"
	case strings.Contains(low, "reset") || strings.Contains(low, "forcibly closed") || strings.Contains(low, "broken pipe") || strings.Contains(low, "eof"):
		return "connection_reset"
	default:
		return "ip_blocked_or_timeout"
	}
}

func isSuspiciousLocalPoisonIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func formatSSHDialError(host string, err error) error {
	if err == nil {
		return nil
	}
	trimmed := strings.TrimSpace(host)
	low := strings.ToLower(err.Error())
	isDNSLookup := net.ParseIP(trimmed) == nil &&
		(strings.Contains(low, "lookup ") || strings.Contains(low, "no such host") || strings.Contains(low, "i/o timeout"))
	if isDNSLookup {
		return errors.New(appTrf(
			"SSH connection failed: DNS lookup failed for %q (%v). Verify the domain name exists or enter your VPS public IPv4 address directly.",
			"Ошибка SSH: не удалось определить IP для домена %q (%v). Проверьте доменное имя или укажите публичный IPv4-адрес VPS напрямую.",
			trimmed, err,
		))
	}
	switch classifyTCPDialFailure(err) {
	case "port_refused":
		return errors.New(appTrf(
			"SSH connection refused on %q (%v). The server is reachable, but SSH is not listening on this port or the VPS firewall rejected it.",
			"Сервер %q отклонил подключение SSH (%v). Хост доступен, но SSH не слушает этот порт или его блокирует файрвол VPS.",
			trimmed, err,
		))
	case "connection_reset":
		return errors.New(appTrf(
			"SSH connection to %q was reset (%v). Your ISP or network firewall may be blocking this VPS IP/port. Try connecting to a working VPN first or check the SSH port.",
			"Соединение SSH с %q было сброшено (%v). Провайдер или сетевой файрвол может блокировать этот IP/порт VPS. Попробуйте подключиться через рабочий VPN или проверьте SSH-порт.",
			trimmed, err,
		))
	default:
		if strings.Contains(low, "timeout") || strings.Contains(low, "unreachable") || strings.Contains(low, "connectex") {
			return errors.New(appTrf(
				"SSH connection to %q timed out (%v). This VPS IP/subnet or SSH port may be blocked by your ISP or dropped by the VPS firewall. Try verifying the IP/port or deploying while connected to a working VPN.",
				"Истекло время подключения SSH к %q (%v). Этот IP/подсеть VPS или SSH-порт может быть заблокирован провайдером или файрволом сервера. Проверьте IP/порт или запустите деплой при подключённом рабочем VPN.",
				trimmed, err,
			))
		}
	}
	return err
}

// PreflightServerHost checks DNS resolution (system DNS vs encrypted DoH) and TCP reachability
// to warn users before deploying when Russian ISP DNS interception or IP/port blocking occurs.
func (s *ServersService) PreflightServerHost(host, sshPort string) ServerPreflightResult {
	trimmedHost := strings.TrimSpace(host)
	trimmedPort := strings.TrimSpace(sshPort)
	if trimmedPort == "" {
		trimmedPort = "22"
	}
	res := ServerPreflightResult{
		Host:      trimmedHost,
		Port:      trimmedPort,
		Diagnosis: "ok",
	}
	if trimmedHost == "" {
		res.Diagnosis = "invalid_host"
		res.Warning = appTr("Enter a VPS public IPv4 address or domain name first.", "Сначала укажите публичный IPv4-адрес или домен VPS.")
		return res
	}
	if pNum, err := strconv.Atoi(trimmedPort); err != nil || pNum < 1 || pNum > 65535 {
		res.Diagnosis = "invalid_host"
		res.Warning = appTr("SSH port must be between 1 and 65535.", "Порт SSH должен быть от 1 до 65535.")
		return res
	}

	preferredGoDNS := ""
	if s.settings != nil {
		preferredGoDNS = s.settings.GetSettings().GoDNS
	}

	if ip := net.ParseIP(trimmedHost); ip != nil {
		res.IsIP = true
		if v4 := ip.To4(); v4 != nil {
			res.SystemIPs = []string{v4.String()}
		}
	} else {
		ctxSys, cancelSys := context.WithTimeout(context.Background(), 4*time.Second)
		sysIPs, sysErr := lookupSystemHostIPv4Fn(ctxSys, trimmedHost)
		cancelSys()
		res.SystemIPs = sysIPs
		if sysErr != nil {
			res.SystemDNSErr = sysErr.Error()
		}

		ctxDoH, cancelDoH := context.WithTimeout(context.Background(), 6*time.Second)
		dohIPs, dohProv, dohErr := lookupDoHHostIPv4Fn(ctxDoH, trimmedHost, preferredGoDNS)
		cancelDoH()
		res.DoHIPs = dohIPs
		res.DoHProvider = dohProv
		if dohErr != nil {
			res.DoHDNSErr = dohErr.Error()
		}

		// Detect DNS interception: system DNS failed while DoH resolved, or system returned bogus local/private IP while DoH returned public IP.
		if len(sysIPs) == 0 && len(dohIPs) > 0 {
			res.DNSIntercepted = true
			res.SuggestedIP = dohIPs[0]
			res.Diagnosis = "dns_blocked"
		} else if len(sysIPs) > 0 && len(dohIPs) > 0 && isSuspiciousLocalPoisonIP(sysIPs[0]) && !isSuspiciousLocalPoisonIP(dohIPs[0]) {
			res.DNSIntercepted = true
			res.SuggestedIP = dohIPs[0]
			res.Diagnosis = "dns_blocked"
		} else if len(sysIPs) == 0 && len(dohIPs) == 0 {
			res.Diagnosis = "dns_not_found"
			res.Warning = appTrf(
				"Domain %q could not be resolved by either system DNS (%s) or encrypted DoH (%s). Check the domain spelling or enter your VPS public IPv4 address directly.",
				"Домен %q не удалось резолвить ни системным DNS (%s), ни через зашифрованный DoH (%s). Проверьте написание домена или укажите публичный IPv4-адрес VPS напрямую.",
				trimmedHost, res.SystemDNSErr, res.DoHDNSErr,
			)
			return res
		}
	}

	probeTarget := trimmedHost
	if res.SuggestedIP != "" {
		probeTarget = res.SuggestedIP
	} else if len(res.SystemIPs) > 0 {
		probeTarget = res.SystemIPs[0]
	} else if len(res.DoHIPs) > 0 {
		probeTarget = res.DoHIPs[0]
	}

	ctxTCP, cancelTCP := context.WithTimeout(context.Background(), 5*time.Second)
	latMs, tcpErr := dialTCPProbeFn(ctxTCP, net.JoinHostPort(probeTarget, trimmedPort))
	cancelTCP()
	if tcpErr == nil {
		res.TCPReachable = true
		res.TCPLatencyMs = latMs
		if res.DNSIntercepted {
			res.Warning = appTrf(
				"Your system/ISP DNS failed to resolve %q (likely Russian UDP/53 DNS interception), but encrypted %s resolved it to %s and SSH port %s is reachable (%d ms). Switch to %s directly.",
				"Системный DNS провайдера не смог резолвить %q (вероятный перехват UDP/53 DNS), но зашифрованный %s вернул IP %s и SSH-порт %s доступен (%d мс). Переключитесь на IP %s напрямую.",
				trimmedHost, res.DoHProvider, res.SuggestedIP, trimmedPort, latMs, res.SuggestedIP,
			)
		} else if !res.IsIP && len(res.SystemIPs) > 0 {
			res.SuggestedIP = res.SystemIPs[0]
		}
		return res
	}

	res.TCPErr = tcpErr.Error()
	tcpDiag := classifyTCPDialFailure(tcpErr)
	if res.DNSIntercepted {
		res.Warning = appTrf(
			"System DNS failed for %q (likely ISP DNS interception; %s resolved it to %s), AND TCP connection to %s:%s also failed (%s). Both the domain and IP/port may be blocked by your ISP or VPS firewall.",
			"Системный DNS не смог найти %q (перехват DNS; %s вернул %s), И подключение TCP к %s:%s тоже не удалось (%s). Возможно, заблокированы и домен, и IP/порт VPS (или закрыт файрвол).",
			trimmedHost, res.DoHProvider, res.SuggestedIP, probeTarget, trimmedPort, res.TCPErr,
		)
		return res
	}

	res.Diagnosis = tcpDiag
	switch tcpDiag {
	case "port_refused":
		res.Warning = appTrf(
			"Host %s is reachable, but TCP port %s refused the connection. Verify SSH is running on port %s and allowed in the VPS firewall.",
			"Хост %s доступен, но TCP-порт %s отклонил соединение. Проверьте, запущен ли SSH на порту %s и открыт ли порт в файрволе VPS.",
			probeTarget, trimmedPort, trimmedPort,
		)
	case "connection_reset":
		res.Warning = appTrf(
			"Connection to %s:%s was reset by the network/firewall. Your ISP may be blocking this IP or SSH port. Try deploying over an active VPN or using another SSH port.",
			"Соединение с %s:%s было сброшено сетью или файрволом. Провайдер может блокировать этот IP или SSH-порт. Попробуйте деплой через активный VPN или другой порт SSH.",
			probeTarget, trimmedPort,
		)
	default:
		res.Warning = appTrf(
			"TCP connection to %s:%s timed out. This VPS IP/subnet or port %s may be blocked by your Russian ISP, or dropped by the VPS firewall. Try checking the VPS firewall, switching SSH port, or connecting to a working VPN before deploying.",
			"Истекло время TCP-подключения к %s:%s. Этот IP/подсеть VPS или порт %s может быть заблокирован провайдером, либо пакеты отбрасывает файрвол VPS. Проверьте файрвол сервера, порт SSH или выполните деплой через рабочий VPN.",
			probeTarget, trimmedPort, trimmedPort,
		)
	}
	return res
}

func sanitizeDeployDNS(dns1, dns2 string) string {
	combined := strings.NewReplacer(",", " ", ";", " ").Replace(dns1 + " " + dns2)
	fields := strings.Fields(combined)
	if len(fields) == 0 {
		return "1.1.1.1,1.0.0.1"
	}
	return strings.Join(fields, ",")
}

func normalizeUnixLF(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

func (s *ServersService) dialSSH(srv ManagedServer) (*ssh.Client, error) {
	client, _, err := s.dialSSHWithDiag(srv)
	return client, err
}

func (s *ServersService) dialSSHWithDiag(srv ManagedServer) (*ssh.Client, string, error) {
	port := strings.TrimSpace(srv.SSHPort)
	if port == "" {
		port = "22"
	}
	login := strings.TrimSpace(srv.SSHLogin)
	if login == "" {
		login = "root"
	}

	var authMethods []ssh.AuthMethod
	if srv.SSHUseKey && strings.TrimSpace(srv.SSHPrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if strings.TrimSpace(srv.SSHKeyPassphrase) != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(srv.SSHPrivateKey), []byte(srv.SSHKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(srv.SSHPrivateKey))
		}
		if err != nil {
			return nil, "", fmt.Errorf("SSH private key parse failed: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if srv.SSHPassword != "" {
		pass := srv.SSHPassword
		authMethods = append(authMethods,
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pass
				}
				return answers, nil
			}),
		)
	}
	if len(authMethods) == 0 {
		return nil, "", errors.New("no SSH credentials (password or private key) provided")
	}

	hostKeyCallback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if srv.KnownHostKeyFP == "" {
			srv.KnownHostKeyFP = fp
			s.updateKnownHostKeyFP(srv.ID, fp)
			return nil
		}
		if srv.KnownHostKeyFP != fp {
			return fmt.Errorf("SSH host key changed (expected %s, got %s): clear cached fingerprint if server was reinstalled", srv.KnownHostKeyFP, fp)
		}
		return nil
	}

	cfg := &ssh.ClientConfig{
		User:            login,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(srv.IP, port), cfg)
	if err != nil {
		trimmed := strings.TrimSpace(srv.IP)
		low := strings.ToLower(err.Error())
		if net.ParseIP(trimmed) == nil && (strings.Contains(low, "lookup ") || strings.Contains(low, "no such host") || strings.Contains(low, "i/o timeout")) {
			preferredGoDNS := ""
			if s.settings != nil {
				preferredGoDNS = s.settings.GetSettings().GoDNS
			}
			ctxDoH, cancelDoH := context.WithTimeout(context.Background(), 6*time.Second)
			dohIPs, dohProv, dohErr := lookupDoHHostIPv4Fn(ctxDoH, trimmed, preferredGoDNS)
			cancelDoH()
			if dohErr == nil && len(dohIPs) > 0 {
				sug := dohIPs[0]
				return nil, sug, errors.New(appTrf(
					"SSH DNS lookup failed for %q (likely ISP DNS interception/NXDOMAIN), while encrypted %s resolved it to %s. Switch the VPS host to %s and retry.",
					"Не удалось определить IP домена %q через системный DNS (вероятный перехват DNS / NXDOMAIN), однако зашифрованный %s вернул IP %s. Замените домен на %s и повторите попытку.",
					trimmed, dohProv, sug, sug,
				))
			}
		}
		return nil, "", formatSSHDialError(srv.IP, err)
	}
	return client, "", nil
}

func sshRootCommand(login, script string) string {
	quoted := shellQuote(script)
	if trimmed := strings.TrimSpace(login); trimmed == "" || trimmed == "root" {
		return "bash -c " + quoted
	}
	return "sudo -S -p '' bash -c " + quoted
}

func sshRootScriptFileCommand(login, remoteScriptPath string) string {
	if trimmed := strings.TrimSpace(login); trimmed == "" || trimmed == "root" {
		return "bash " + remoteScriptPath
	}
	return "sudo -S -p '' bash " + remoteScriptPath
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sshRunCapture(ctx context.Context, client *ssh.Client, login, sudoPass, cmd string, onLine func(string)) (string, error) {
	return sshRunCaptureRaw(ctx, client, login, sudoPass, sshRootCommand(login, cmd), onLine)
}

func sshRunScriptFile(ctx context.Context, client *ssh.Client, login, sudoPass, remoteScriptPath string, onLine func(string)) (string, error) {
	return sshRunCaptureRaw(ctx, client, login, sudoPass, sshRootScriptFileCommand(login, remoteScriptPath), onLine)
}

func sshRunCaptureRaw(ctx context.Context, client *ssh.Client, login, sudoPass, fullCmd string, onLine func(string)) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	var combined bytes.Buffer
	var mu sync.Mutex
	pr, pw := io.Pipe()

	sess.Stdout = pw
	sess.Stderr = pw

	trimmedLogin := strings.TrimSpace(login)
	if trimmedLogin != "root" && trimmedLogin != "" && sudoPass != "" {
		sess.Stdin = strings.NewReader(sudoPass + "\n")
	}

	if err := sess.Start(fullCmd); err != nil {
		_ = pw.Close()
		return "", err
	}

	doneScan := make(chan struct{})
	go func() {
		defer close(doneScan)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
		for sc.Scan() {
			clean := strings.TrimSpace(stripANSICodes(sc.Text()))
			if clean == "" {
				continue
			}
			mu.Lock()
			combined.WriteString(clean + "\n")
			mu.Unlock()
			if onLine != nil {
				onLine(clean)
			}
		}
	}()

	waitCh := make(chan error, 1)
	go func() {
		err := sess.Wait()
		_ = pw.Close()
		<-doneScan
		waitCh <- err
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return combined.String(), ctx.Err()
	case err := <-waitCh:
		return combined.String(), err
	}
}

type deployStageFile struct {
	name string
	data []byte
	mode os.FileMode
}

func sftpUploadStage(client *ssh.Client, stageDir string, files []deployStageFile) error {
	sc, err := sftp.NewClient(client)
	if err != nil {
		return err
	}
	defer sc.Close()

	if err := sc.MkdirAll(stageDir); err != nil {
		return fmt.Errorf("create staging dir %s: %w", stageDir, err)
	}
	_ = sc.Chmod(stageDir, 0o700)

	for _, item := range files {
		remotePath := stageDir + "/" + item.name
		f, err := sc.Create(remotePath)
		if err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
		if _, err := io.Copy(f, bytes.NewReader(item.data)); err != nil {
			_ = f.Close()
			return fmt.Errorf("%s: %w", item.name, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
		if err := sc.Chmod(remotePath, item.mode); err != nil {
			return fmt.Errorf("chmod %s: %w", item.name, err)
		}
	}
	return nil
}

func buildDeployRunnerScript(stageDir, action string, hasBinary bool, envVars [][2]string) []byte {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("STAGE=" + shellQuote(stageDir) + "\n")
	b.WriteString("trap 'rm -rf \"$STAGE\"' EXIT\n")
	b.WriteString("export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH\"\n")
	if hasBinary {
		b.WriteString("rm -f /tmp/deploy.sh /tmp/wdtt-server /tmp/wdtt-admin.token /tmp/wdtt-main.password /tmp/wdtt-bot.token 2>/dev/null || true\n")
		b.WriteString("mv -f \"$STAGE/deploy.sh\" /tmp/deploy.sh || exit 1\n")
		b.WriteString("mv -f \"$STAGE/wdtt-server\" /tmp/wdtt-server || exit 1\n")
		b.WriteString("mv -f \"$STAGE/wdtt-admin.token\" /tmp/wdtt-admin.token || exit 1\n")
		b.WriteString("mv -f \"$STAGE/wdtt-main.password\" /tmp/wdtt-main.password || exit 1\n")
		b.WriteString("mv -f \"$STAGE/wdtt-bot.token\" /tmp/wdtt-bot.token || exit 1\n")
		b.WriteString("chmod 700 /tmp/deploy.sh || exit 1\n")
		b.WriteString("chmod 755 /tmp/wdtt-server || exit 1\n")
		b.WriteString("chmod 600 /tmp/wdtt-admin.token /tmp/wdtt-main.password /tmp/wdtt-bot.token || exit 1\n")
	} else {
		b.WriteString("rm -f /tmp/deploy.sh 2>/dev/null || true\n")
		b.WriteString("mv -f \"$STAGE/deploy.sh\" /tmp/deploy.sh || exit 1\n")
		b.WriteString("chmod 700 /tmp/deploy.sh || exit 1\n")
	}
	for _, kv := range envVars {
		if kv[0] == "" {
			continue
		}
		b.WriteString("export " + kv[0] + "=" + shellQuote(kv[1]) + "\n")
	}
	if action == "" {
		b.WriteString("bash /tmp/deploy.sh\n")
	} else {
		b.WriteString("bash /tmp/deploy.sh " + shellQuote(action) + "\n")
	}
	return normalizeUnixLF([]byte(b.String()))
}

func deployOutputTail(output string, maxLines int) string {
	lines := strings.Split(output, "\n")
	var filtered []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "WDTT_PROGRESS|") || strings.HasPrefix(line, "WDTT_ADMIN_PIN|") {
			continue
		}
		filtered = append(filtered, line)
	}
	if len(filtered) == 0 {
		return ""
	}
	if len(filtered) > maxLines {
		filtered = filtered[len(filtered)-maxLines:]
	}
	return strings.Join(filtered, " | ")
}

func summarizeDeployFailure(output string, execErr error) string {
	low := strings.ToLower(output)
	tail := deployOutputTail(output, 3)

	switch {
	case strings.Contains(low, "operation not permitted"):
		return appTr(
			"VPS cannot create TUN interface (enable TUN/TAP in your VPS control panel)",
			"VPS не может создать TUN-интерфейс (включите TUN/TAP в панели управления VPS)",
		)
	case strings.Contains(low, "sudo:") || strings.Contains(low, "incorrect password attempts") || strings.Contains(low, "a password is required"):
		if tail != "" {
			return appTrf("sudo authentication failed on VPS: %s", "Ошибка прав sudo на VPS: %s", tail)
		}
		return appTr("sudo authentication failed on VPS (check SSH/sudo password or root login)", "Ошибка прав sudo на VPS (проверьте пароль или используйте root)")
	case strings.Contains(low, "unsupported distribution") || strings.Contains(low, "неподдерживаемый дистрибутив") || strings.Contains(low, "os-release not found"):
		if tail != "" {
			return tail
		}
	case strings.Contains(low, "bash: command not found") || strings.Contains(low, "bash: not found"):
		return appTr(
			"bash is missing on the target VPS (install bash or use Debian/Ubuntu/CentOS/AlmaLinux/Fedora/Arch)",
			"На целевом VPS не установлен bash (установите bash или используйте Debian/Ubuntu/CentOS/AlmaLinux/Fedora/Arch)",
		)
	}

	if execErr != nil {
		if tail != "" {
			return fmt.Sprintf("%s — %s", execErr.Error(), tail)
		}
		return appTrf("%s (no console output received; check SSH user permissions/shell and /var/log/wdtt-install.log on the VPS)", "%s (сервер не вернул вывод; проверьте права/shell SSH-пользователя и /var/log/wdtt-install.log на VPS)", execErr.Error())
	}
	if tail != "" {
		return tail
	}
	return appTr("WDTT service did not confirm active status", "Сервис WDTT не подтвердил запуск (WDTT_DEPLOY_OK не получен)")
}

var (
	progressLineRe = regexp.MustCompile(`^WDTT_PROGRESS\|(\d+(?:\.\d+)?)\|(.+)$`)
	adminPinRe     = regexp.MustCompile(`WDTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]+)`)
)

func (s *ServersService) emitDeployProgress(serverID string, p float64, step, status, errMsg string) {
	s.emitDeployProgressWithHint(serverID, p, step, status, errMsg, "")
}

func (s *ServersService) emitDeployProgressWithHint(serverID string, p float64, step, status, errMsg, suggestedIP string) {
	emitEvent("deploy:progress", DeployProgressEvent{
		ServerID:    serverID,
		Progress:    p,
		Step:        step,
		Status:      status,
		Error:       errMsg,
		SuggestedIP: suggestedIP,
	})
}

func (s *ServersService) emitDeployLog(serverID, line string) {
	emitEvent("deploy:log", map[string]string{
		"serverId": serverID,
		"line":     line,
	})
	AppLog("INFO", appTrf("[SERVERS] [DEPLOY:%s] %s", "[SERVERS] [ДЕПЛОЙ:%s] %s", serverID, line))
}

// CancelDeploy aborts any active SSH deployment/uninstallation.
func (s *ServersService) CancelDeploy() error {
	s.deployMu.Lock()
	cancel := s.deployCancel
	client := s.activeClient
	s.deployMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if client != nil {
		_ = client.Close()
	}
	return nil
}

// DeployServer uploads embedded wdtt-server + deploy.sh and executes deployment over SSH.
func (s *ServersService) DeployServer(serverID string) error {
	srv, ok := s.GetServer(serverID)
	if !ok {
		return errors.New("server not found")
	}
	AppLog("INFO", appTrf("[SERVERS] Starting SSH deploy on %q (%s)", "[SERVERS] Запуск деплоя по SSH на %q (%s)", srv.Name, srv.IP))

	s.deployMu.Lock()
	if s.deployActive {
		s.deployMu.Unlock()
		return errors.New("another deploy operation is already running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	s.deployActive = true
	s.deployCancel = cancel
	s.deployMu.Unlock()

	defer func() {
		cancel()
		s.deployMu.Lock()
		if s.activeClient != nil {
			_ = s.activeClient.Close()
			s.activeClient = nil
		}
		s.deployActive = false
		s.deployCancel = nil
		s.deployMu.Unlock()
	}()

	return s.deploySingleInternal(ctx, srv)
}

// DeployMultipleServers deploys sequentially to multiple ManagedServer targets.
func (s *ServersService) DeployMultipleServers(serverIDs []string) error {
	if len(serverIDs) == 0 {
		return errors.New("no servers selected")
	}
	s.deployMu.Lock()
	if s.deployActive {
		s.deployMu.Unlock()
		return errors.New("another deploy operation is already running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(serverIDs))*7*time.Minute)
	s.deployActive = true
	s.deployCancel = cancel
	s.deployMu.Unlock()

	defer func() {
		cancel()
		s.deployMu.Lock()
		if s.activeClient != nil {
			_ = s.activeClient.Close()
			s.activeClient = nil
		}
		s.deployActive = false
		s.deployCancel = nil
		s.deployMu.Unlock()
	}()

	var firstErr error
	for _, id := range serverIDs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		srv, ok := s.GetServer(id)
		if !ok {
			continue
		}
		if err := s.deploySingleInternal(ctx, srv); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *ServersService) deployLanguage() string {
	if s != nil && s.settings != nil {
		if strings.EqualFold(strings.TrimSpace(s.settings.GetSettings().Language), "ru") {
			return "ru"
		}
	}
	return "en"
}

func (s *ServersService) deploySingleInternal(ctx context.Context, srv ManagedServer) error {
	deployLang := s.deployLanguage()
	core.SetLogLanguage(deployLang)
	if net.ParseIP(strings.TrimSpace(srv.IP)) == nil {
		s.emitDeployLog(srv.ID, appTrf(
			"[WARN] Host %q is a domain name. If your ISP intercepts UDP/53 DNS, use the VPS public IPv4 address directly.",
			"[WARN] Адрес %q является доменом. При перехвате DNS провайдером рекомендуется указывать публичный IPv4-адрес VPS напрямую.",
			srv.IP,
		))
	}
	s.emitDeployProgress(srv.ID, 0.02, appTr("Connecting via SSH...", "Подключение по SSH..."), "running", "")
	client, suggestedIP, err := s.dialSSHWithDiag(srv)
	if err != nil {
		s.emitDeployLog(srv.ID, "[ERROR] "+err.Error())
		s.emitDeployProgressWithHint(srv.ID, 0, appTr("SSH error", "Ошибка SSH"), "error", err.Error(), suggestedIP)
		return err
	}
	s.deployMu.Lock()
	s.activeClient = client
	s.deployMu.Unlock()
	defer func() {
		_ = client.Close()
		s.deployMu.Lock()
		if s.activeClient == client {
			s.activeClient = nil
		}
		s.deployMu.Unlock()
	}()

	sudoPass := srv.effectiveSudoPass()
	s.emitDeployProgress(srv.ID, 0.04, appTr("Detecting VPS CPU architecture...", "Определение архитектуры VPS..."), "running", "")
	archOut, err := sshRunCapture(ctx, client, srv.SSHLogin, sudoPass, "uname -m", nil)
	if err != nil && strings.TrimSpace(archOut) == "" {
		err = fmt.Errorf("detect VPS arch: %w", err)
		AppLog("ERROR", appTrf("[SERVERS] Architecture detection failed on %q (%s): %v", "[SERVERS] Не удалось определить архитектуру на %q (%s): %v", srv.Name, srv.IP, err))
		s.emitDeployProgress(srv.ID, 0, appTr("Failed to detect architecture", "Ошибка определения архитектуры"), "error", err.Error())
		return err
	}
	archName, serverBin, err := deployassets.ServerBinaryForArch(strings.TrimSpace(archOut))
	if err != nil {
		AppLog("ERROR", appTrf("[SERVERS] Unsupported VPS architecture on %q (%s): %v", "[SERVERS] Неподдерживаемая архитектура VPS %q (%s): %v", srv.Name, srv.IP, err))
		s.emitDeployProgress(srv.ID, 0, appTr("Unsupported VPS architecture", "Неподдерживаемая архитектура VPS"), "error", err.Error())
		return err
	}
	s.emitDeployLog(srv.ID, appTrf("VPS architecture: %s (%d bytes)", "Архитектура VPS: %s (%d байт)", archName, len(serverBin)))

	adminToken := strings.TrimSpace(srv.AdminAPIToken)
	if adminToken == "" {
		adminToken = generateRandomToken(32)
	}
	mainPass := strings.TrimSpace(srv.AdminPassword)
	if mainPass == "" {
		mainPass = generateMainPassword()
	}

	scriptName := "deploy_" + deployLang + ".sh"
	scriptBytes := normalizeUnixLF(deployassets.DeployScriptForLanguage(deployLang))
	AppLog("INFO", appTrf("[SERVERS] Selected %s deployment script (lang=%s) for %q (%s)", "[SERVERS] Выбран скрипт деплоя %s (lang=%s) для %q (%s)", scriptName, deployLang, srv.Name, srv.IP))

	dtlsPort := srv.DTLSPort
	if dtlsPort <= 0 {
		dtlsPort = 56000
	}
	wgPort := srv.WGPort
	if wgPort <= 0 {
		wgPort = 56001
	}
	adminPort := srv.AdminPort
	if adminPort <= 0 {
		adminPort = 56002
	}
	directPort := srv.DirectPort
	rawPort := srv.RawPort
	if s.settings != nil {
		st := s.settings.GetSettings()
		if !srv.ManualPortsEnabled {
			if directPort <= 0 {
				directPort = st.DefaultDirectPort
			}
			if rawPort <= 0 {
				rawPort = st.DefaultRawPort
			}
		}
	}
	sshPortNum, _ := strconv.Atoi(srv.SSHPort)
	if sshPortNum <= 0 {
		sshPortNum = 22
	}
	dnsServers := sanitizeDeployDNS(srv.DNS1, srv.DNS2)

	envVars := [][2]string{
		{"WDTT_DNS_SERVERS", dnsServers},
		{"WDTT_DTLS_PORT", strconv.Itoa(dtlsPort)},
		{"WDTT_WG_PORT", strconv.Itoa(wgPort)},
		{"WDTT_ADMIN_PORT", strconv.Itoa(adminPort)},
		{"WDTT_SSH_PORT", strconv.Itoa(sshPortNum)},
	}
	if adminID := strings.TrimSpace(srv.AdminID); adminID != "" {
		envVars = append(envVars, [2]string{"WDTT_ADMIN_ID", adminID})
	}
	if directPort > 0 {
		envVars = append(envVars, [2]string{"WDTT_DIRECT_PORT", strconv.Itoa(directPort)})
	}
	if rawPort > 0 {
		envVars = append(envVars, [2]string{"WDTT_RAW_PORT", strconv.Itoa(rawPort)})
	}

	stageDir := "/tmp/wdtt-stage-" + generateRandomToken(6)
	runnerBytes := buildDeployRunnerScript(stageDir, "", true, envVars)

	s.emitDeployProgress(srv.ID, 0.06, appTrf("Uploading wdtt-server and %s...", "Загрузка wdtt-server и %s...", scriptName), "running", "")
	err = sftpUploadStage(client, stageDir, []deployStageFile{
		{name: "deploy.sh", data: scriptBytes, mode: 0o700},
		{name: "wdtt-server", data: serverBin, mode: 0o755},
		{name: "wdtt-admin.token", data: []byte(adminToken), mode: 0o600},
		{name: "wdtt-main.password", data: []byte(mainPass), mode: 0o600},
		{name: "wdtt-bot.token", data: []byte(strings.TrimSpace(srv.BotToken)), mode: 0o600},
		{name: "run.sh", data: runnerBytes, mode: 0o700},
	})
	if err != nil {
		AppLog("ERROR", appTrf("[SERVERS] SFTP staging upload failed on %q (%s): %v", "[SERVERS] Ошибка SFTP загрузки на %q (%s): %v", srv.Name, srv.IP, err))
		s.emitDeployProgress(srv.ID, 0, appTr("SFTP upload error", "Ошибка SFTP"), "error", err.Error())
		return err
	}

	s.emitDeployProgress(srv.ID, 0.10, appTrf("Executing %s...", "Выполнение %s...", scriptName), "running", "")
	output, execErr := sshRunScriptFile(ctx, client, srv.SSHLogin, sudoPass, stageDir+"/run.sh", func(line string) {
		if m := progressLineRe.FindStringSubmatch(line); len(m) == 3 {
			if val, err := strconv.ParseFloat(m[1], 64); err == nil {
				s.emitDeployProgress(srv.ID, val, m[2], "running", "")
			}
			return
		}
		s.emitDeployLog(srv.ID, line)
	})

	pinMatch := adminPinRe.FindStringSubmatch(output)
	var certPin string
	if len(pinMatch) == 2 {
		certPin = pinMatch[1]
	}

	if ctx.Err() != nil {
		s.emitDeployProgress(srv.ID, 0, appTr("Cancelled", "Отменено"), "cancelled", ctx.Err().Error())
		return ctx.Err()
	}

	if !strings.Contains(output, "WDTT_DEPLOY_OK") || certPin == "" {
		msg := summarizeDeployFailure(output, execErr)
		if execErr == nil && !strings.Contains(strings.ToLower(output), "operation not permitted") && certPin == "" && strings.Contains(output, "WDTT_DEPLOY_OK") {
			msg = appTr("Admin TLS pin was not emitted by installer", "Установщик не вернул TLS-пин админ-панели")
		}
		AppLog("ERROR", appTrf("[SERVERS] Deploy failed on %q (%s): %s", "[SERVERS] Деплой завершился с ошибкой на %q (%s): %s", srv.Name, srv.IP, msg))
		srv.LastDeployStatus = "error: " + msg
		srv.LastDeployAt = time.Now().Unix()
		_, _ = s.SaveServer(srv)
		s.emitDeployProgress(srv.ID, 0, appTr("Deploy error", "Ошибка деплоя"), "error", msg)
		return errors.New(msg)
	}

	srv.AdminAPIToken = adminToken
	srv.AdminPassword = mainPass
	srv.AdminCertPin = certPin
	srv.DirectPort = directPort
	srv.RawPort = rawPort
	srv.LastDeployStatus = "active"
	srv.LastDeployAt = time.Now().Unix()
	if _, err := s.SaveServer(srv); err != nil {
		return err
	}

	s.emitDeployProgress(srv.ID, 1.0, appTr("Server deployed and active!", "Сервер развёрнут и активен!"), "success", "")
	return nil
}

// UninstallServer stops the remote service, cleans firewall rules, removes /usr/local/bin/wdtt-server, and keeps passwords.json.
func (s *ServersService) UninstallServer(serverID string) error {
	srv, ok := s.GetServer(serverID)
	if !ok {
		return errors.New("server not found")
	}
	deployLang := s.deployLanguage()
	core.SetLogLanguage(deployLang)
	AppLog("INFO", appTrf("[SERVERS] Starting SSH uninstall on %q (%s, scriptLang=%s)", "[SERVERS] Запуск SSH удаления на %q (%s, scriptLang=%s)", srv.Name, srv.IP, deployLang))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	s.emitDeployProgress(srv.ID, 0.05, appTr("Connecting to server...", "Подключение к серверу..."), "running", "")
	client, err := s.dialSSH(srv)
	if err != nil {
		s.emitDeployProgress(srv.ID, 0, appTr("SSH error", "Ошибка SSH"), "error", err.Error())
		return err
	}
	defer client.Close()

	dtlsPort := srv.DTLSPort
	if dtlsPort <= 0 {
		dtlsPort = 56000
	}
	wgPort := srv.WGPort
	if wgPort <= 0 {
		wgPort = 56001
	}
	sshPort, _ := strconv.Atoi(srv.SSHPort)
	if sshPort <= 0 {
		sshPort = 22
	}

	s.emitDeployProgress(srv.ID, 0.25, appTr("Running uninstall via deploy script...", "Запуск uninstall через deploy.sh..."), "running", "")
	uninstallStage := "/tmp/wdtt-stage-" + generateRandomToken(6)
	uninstallScript := normalizeUnixLF(deployassets.DeployScriptForLanguage(deployLang))
	uninstallRunner := buildDeployRunnerScript(uninstallStage, "uninstall", false, [][2]string{
		{"WDTT_DTLS_PORT", strconv.Itoa(dtlsPort)},
		{"WDTT_WG_PORT", strconv.Itoa(wgPort)},
		{"WDTT_ADMIN_PORT", strconv.Itoa(srv.AdminPort)},
		{"WDTT_SSH_PORT", strconv.Itoa(sshPort)},
	})
	if err := sftpUploadStage(client, uninstallStage, []deployStageFile{
		{name: "deploy.sh", data: uninstallScript, mode: 0o700},
		{name: "run.sh", data: uninstallRunner, mode: 0o700},
	}); err != nil {
		s.emitDeployProgress(srv.ID, 0, appTr("SFTP upload error", "Ошибка SFTP"), "error", err.Error())
		return err
	}
	_, err = sshRunScriptFile(ctx, client, srv.SSHLogin, srv.effectiveSudoPass(), uninstallStage+"/run.sh", func(line string) {
		s.emitDeployLog(srv.ID, line)
	})
	if err != nil {
		s.emitDeployProgress(srv.ID, 0, appTr("Uninstall failed", "Ошибка удаления"), "error", err.Error())
		return err
	}
	srv.LastDeployStatus = "uninstalled"
	srv.LastDeployAt = time.Now().Unix()
	_, _ = s.SaveServer(srv)
	s.emitDeployProgress(srv.ID, 1.0, appTr("WDTT uninstalled from server (passwords.json preserved)", "WDTT удалён с сервера (passwords.json сохранён)"), "success", "")
	return nil
}

// CheckServerSSH inspects service status, binary, TUN interface, TLS pin, and listening ports over SSH.
func (s *ServersService) CheckServerSSH(serverID string) (ServerSSHStatus, error) {
	srv, ok := s.GetServer(serverID)
	if !ok {
		return ServerSSHStatus{}, errors.New("server not found")
	}
	AppLog("INFO", appTrf("[SERVERS] Checking server status over SSH: %q (%s)", "[SERVERS] Проверка статуса сервера по SSH: %q (%s)", srv.Name, srv.IP))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	client, err := s.dialSSH(srv)
	if err != nil {
		return ServerSSHStatus{Reachable: false, Error: err.Error()}, err
	}
	defer client.Close()

	script := `
echo "ARCH:$(uname -m)"
echo "SVC:$(systemctl is-active wdtt 2>/dev/null || echo unknown)"
if [ -x /usr/local/bin/wdtt-server ]; then echo "BIN:1"; else echo "BIN:0"; fi
if ip link show wdtt0 >/dev/null 2>&1; then echo "TUN:1"; else echo "TUN:0"; fi
if [ -s /etc/wdtt/admin.crt ]; then
  pin=$(openssl x509 -in /etc/wdtt/admin.crt -outform DER 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A)
  [ -n "$pin" ] && echo "PIN:sha256/$pin"
fi
if [ -s /etc/wdtt/admin.token ]; then
  echo "TOK:$(cat /etc/wdtt/admin.token 2>/dev/null | tr -d '\r\n')"
fi
echo "PORTS:$(ss -tulnp 2>/dev/null | grep wdtt-server | awk '{print $1":"$5}' | paste -sd ',' -)"
`
	out, err := sshRunCapture(ctx, client, srv.SSHLogin, srv.effectiveSudoPass(), script, nil)
	if err != nil && out == "" {
		return ServerSSHStatus{Reachable: false, Error: err.Error()}, err
	}

	res := ServerSSHStatus{Reachable: true}
	var synced bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ARCH:"):
			res.Arch = strings.TrimPrefix(line, "ARCH:")
		case strings.HasPrefix(line, "SVC:"):
			res.ServiceStatus = strings.TrimPrefix(line, "SVC:")
			res.ServiceActive = res.ServiceStatus == "active"
		case strings.HasPrefix(line, "BIN:"):
			res.BinaryInstalled = strings.TrimPrefix(line, "BIN:") == "1"
		case strings.HasPrefix(line, "TUN:"):
			res.TunInterfaceUp = strings.TrimPrefix(line, "TUN:") == "1"
		case strings.HasPrefix(line, "PIN:"):
			res.AdminPin = strings.TrimPrefix(line, "PIN:")
			if res.AdminPin != "" && srv.AdminCertPin == "" {
				srv.AdminCertPin = res.AdminPin
				synced = true
			}
		case strings.HasPrefix(line, "TOK:"):
			tok := strings.TrimPrefix(line, "TOK:")
			if tok != "" && srv.AdminAPIToken == "" {
				srv.AdminAPIToken = tok
				synced = true
			}
		case strings.HasPrefix(line, "PORTS:"):
			res.ListeningSummary = strings.TrimPrefix(line, "PORTS:")
		}
	}
	if synced {
		_, _ = s.SaveServer(srv)
	}
	return res, nil
}

// ─── TLS-Pinned HTTPS Admin API ───

type adminAPIWireRecord struct {
	Password      string   `json:"password"`
	Label         string   `json:"label"`
	VkHash        string   `json:"vk_hash"`
	Ports         string   `json:"ports"`
	MaxDevices    int      `json:"max_devices"`
	DeviceIDs     []string `json:"device_ids"`
	ExpiresAt     int64    `json:"expires_at"`
	IsDeactivated bool     `json:"is_deactivated"`
	DownBytes     int64    `json:"down_bytes"`
	UpBytes       int64    `json:"up_bytes"`
	ActiveDevices int      `json:"active_devices"`
	DiagKey       string   `json:"diag_key"`
	RawPort       int      `json:"raw_port"`
	DirectPort    int      `json:"direct_port"`
}

func (w adminAPIWireRecord) toPublic() AdminPasswordRecord {
	return AdminPasswordRecord{
		Password:      w.Password,
		Label:         w.Label,
		VkHash:        w.VkHash,
		Ports:         w.Ports,
		MaxDevices:    w.MaxDevices,
		DeviceIDs:     w.DeviceIDs,
		ExpiresAt:     w.ExpiresAt,
		IsDeactivated: w.IsDeactivated,
		DownBytes:     w.DownBytes,
		UpBytes:       w.UpBytes,
		ActiveDevices: w.ActiveDevices,
		DiagKey:       w.DiagKey,
		RawPort:       w.RawPort,
		DirectPort:    w.DirectPort,
	}
}

func (s *ServersService) adminRequest(serverID, method, endpoint string, form url.Values) ([]byte, error) {
	srv, ok := s.GetServer(serverID)
	if !ok {
		return nil, errors.New("server not found")
	}
	if strings.TrimSpace(srv.AdminAPIToken) == "" {
		return nil, errors.New("admin API token is missing for this server")
	}
	port := srv.AdminPort
	if port <= 0 {
		port = 56002
	}
	client := httpClientWithOptionalPin(srv.AdminCertPin, false)
	baseURL := "https://" + net.JoinHostPort(srv.IP, strconv.Itoa(port))

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, baseURL+endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+srv.AdminAPIToken)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(raw, resp.StatusCode)
	}
	return raw, nil
}

func (s *ServersService) AdminListPasswords(serverID string) ([]AdminPasswordRecord, error) {
	raw, err := s.adminRequest(serverID, http.MethodGet, "/admin/passwords", nil)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Passwords []adminAPIWireRecord `json:"passwords"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	out := make([]AdminPasswordRecord, len(payload.Passwords))
	for i, w := range payload.Passwords {
		out[i] = w.toPublic()
	}
	return out, nil
}

func (s *ServersService) AdminCreatePassword(serverID, vkHash string, days, maxDevices int, label string) (AdminPasswordRecord, error) {
	if days <= 0 {
		days = 30
	}
	if maxDevices <= 0 {
		maxDevices = 1
	}
	form := url.Values{}
	form.Set("vk_hash", strings.TrimSpace(vkHash))
	form.Set("days", strconv.Itoa(days))
	form.Set("max_devices", strconv.Itoa(maxDevices))
	if strings.TrimSpace(label) != "" {
		form.Set("label", strings.TrimSpace(label))
	}
	raw, err := s.adminRequest(serverID, http.MethodPost, "/admin/passwords", form)
	if err != nil {
		AppLog("ERROR", appTrf("[SERVERS] AdminCreatePassword failed on server id=%s: %v", "[SERVERS] Ошибка создания пароля на сервере id=%s: %v", serverID, err))
		return AdminPasswordRecord{}, err
	}
	var w adminAPIWireRecord
	if err := json.Unmarshal(raw, &w); err != nil {
		return AdminPasswordRecord{}, err
	}
	AppLog("INFO", appTrf("[SERVERS] Created client password slot on server id=%s (label=%q, maxDevices=%d, days=%d)", "[SERVERS] Создан клиентский пароль на сервере id=%s (метка=%q, макс.устройств=%d, дней=%d)", serverID, label, maxDevices, days))
	return w.toPublic(), nil
}

func (s *ServersService) AdminUpdatePassword(serverID, password, label, vkHash string, maxDevices, days int) (AdminPasswordRecord, error) {
	form := url.Values{}
	form.Set("password", password)
	if label != "" {
		form.Set("label", label)
	}
	if vkHash != "" {
		form.Set("vk_hash", vkHash)
	}
	if maxDevices > 0 {
		form.Set("max_devices", strconv.Itoa(maxDevices))
	}
	if days > 0 {
		form.Set("days", strconv.Itoa(days))
	}
	raw, err := s.adminRequest(serverID, http.MethodPost, "/admin/passwords/update", form)
	if err != nil {
		AppLog("ERROR", appTrf("[SERVERS] AdminUpdatePassword failed on server id=%s: %v", "[SERVERS] Ошибка обновления пароля на сервере id=%s: %v", serverID, err))
		return AdminPasswordRecord{}, err
	}
	var w adminAPIWireRecord
	if err := json.Unmarshal(raw, &w); err != nil {
		return AdminPasswordRecord{}, err
	}
	AppLog("INFO", appTrf("[SERVERS] Updated client password slot on server id=%s (label=%q, maxDevices=%d, days=%d)", "[SERVERS] Обновлён клиентский пароль на сервере id=%s (метка=%q, макс.устройств=%d, дней=%d)", serverID, label, maxDevices, days))
	return w.toPublic(), nil
}

func (s *ServersService) AdminDeactivatePassword(serverID, password string) (AdminPasswordRecord, error) {
	return s.adminPasswordAction(serverID, "/admin/passwords/deactivate", password)
}

func (s *ServersService) AdminActivatePassword(serverID, password string) (AdminPasswordRecord, error) {
	return s.adminPasswordAction(serverID, "/admin/passwords/activate", password)
}

func (s *ServersService) adminPasswordAction(serverID, path, password string) (AdminPasswordRecord, error) {
	form := url.Values{}
	form.Set("password", password)
	raw, err := s.adminRequest(serverID, http.MethodPost, path, form)
	if err != nil {
		AppLog("ERROR", appTrf("[SERVERS] %s failed on server id=%s: %v", "[SERVERS] Запрос %s завершился ошибкой на сервере id=%s: %v", path, serverID, err))
		return AdminPasswordRecord{}, err
	}
	var w adminAPIWireRecord
	if err := json.Unmarshal(raw, &w); err != nil {
		return AdminPasswordRecord{}, err
	}
	AppLog("INFO", appTrf("[SERVERS] %s succeeded on server id=%s", "[SERVERS] Запрос %s выполнен успешно на сервере id=%s", path, serverID))
	return w.toPublic(), nil
}

func (s *ServersService) AdminUnbindDevice(serverID, password, deviceID string) (AdminPasswordRecord, error) {
	form := url.Values{}
	form.Set("password", password)
	form.Set("device_id", deviceID)
	raw, err := s.adminRequest(serverID, http.MethodPost, "/admin/passwords/unbind-device", form)
	if err != nil {
		AppLog("ERROR", appTrf("[SERVERS] AdminUnbindDevice failed on server id=%s: %v", "[SERVERS] Ошибка отвязки устройства на сервере id=%s: %v", serverID, err))
		return AdminPasswordRecord{}, err
	}
	var w adminAPIWireRecord
	if err := json.Unmarshal(raw, &w); err != nil {
		return AdminPasswordRecord{}, err
	}
	AppLog("INFO", appTrf("[SERVERS] Unbound device on server id=%s", "[SERVERS] Устройство отвязано на сервере id=%s", serverID))
	return w.toPublic(), nil
}

func (s *ServersService) AdminDeletePassword(serverID, password string) error {
	form := url.Values{}
	form.Set("password", password)
	_, err := s.adminRequest(serverID, http.MethodPost, "/admin/passwords/delete", form)
	if err == nil {
		AppLog("INFO", appTrf("[SERVERS] Deleted client password slot on server id=%s", "[SERVERS] Удалён клиентский пароль на сервере id=%s", serverID))
	}
	return err
}

func (s *ServersService) AdminBuildShareLinks(serverID string, rec AdminPasswordRecord) (ShareLinksResult, error) {
	srv, ok := s.GetServer(serverID)
	if !ok {
		return ShareLinksResult{}, errors.New("server not found")
	}
	p := s.profileFromAdminRecord(srv, rec)
	confData, _ := json.MarshalIndent(qwdttConfFile{
		Name:           p.Name,
		Peer:           p.ServerAddr,
		VkHashes:       strings.Join(p.Hashes, ","),
		WorkersPerHash: p.Workers,
		ListenPort:     0,
		Password:       p.Password,
		DiagKey:        p.DiagKey,
		RawPort:        p.RawPort,
		DirectPort:     p.DirectPort,
	}, "", "  ")
	return ShareLinksResult{
		QwdttURI: BuildQwdttURI(p),
		WdttURI:  BuildWdttURI(p, srv.WGPort, 1080),
		ConfJSON: string(confData),
	}, nil
}

func (s *ServersService) ImportAdminPasswordAsProfile(serverID string, rec AdminPasswordRecord) (Profile, error) {
	if s.profiles == nil {
		return Profile{}, errors.New("profiles service unavailable")
	}
	srv, ok := s.GetServer(serverID)
	if !ok {
		return Profile{}, errors.New("server not found")
	}
	return s.profiles.SaveProfile(s.profileFromAdminRecord(srv, rec))
}

func (s *ServersService) profileFromAdminRecord(srv ManagedServer, rec AdminPasswordRecord) Profile {
	name := rec.Label
	if name == "" {
		name = srv.Name
	} else if srv.Name != "" && srv.Name != srv.IP {
		name = srv.Name + " · " + rec.Label
	}
	dtlsPort := srv.DTLSPort
	if dtlsPort <= 0 {
		dtlsPort = 56000
	}
	hashes := core.ParseHashes(rec.VkHash)
	if len(hashes) == 0 && srv.HashList != "" {
		hashes = core.ParseHashes(srv.HashList)
	}
	workers := srv.Workers
	if workers <= 0 {
		workers = 4
	}
	return Profile{
		Name:       name,
		GroupID:    "default",
		ServerAddr: net.JoinHostPort(srv.IP, strconv.Itoa(dtlsPort)),
		Password:   rec.Password,
		Hashes:     hashes,
		Workers:    workers,
		RawPort:    rec.RawPort,
		DirectPort: rec.DirectPort,
		DiagKey:    rec.DiagKey,
		AdminPort:  srv.AdminPort,
		AdminPin:   srv.AdminCertPin,
	}
}
