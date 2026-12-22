import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { formatBytes, formatDuration, formatGiB, detectFlagCode } from "./lib/format";
import { resolveEffectiveEndpoint } from "./lib/ports";
import { ModalDialog } from "./components/ModalDialog";
import { ConnectPage } from "./pages/ConnectPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { BypassPage } from "./pages/BypassPage";
import { LogsPage } from "./pages/LogsPage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { ServersPage } from "./pages/ServersPage";
import { SettingsPage } from "./pages/SettingsPage";
import { api } from "./lib/api";

describe("BetterPWDTT formatting helpers", () => {
  it("formats bytes, GiB quotas, and durations cleanly in English default and Russian", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(2048, "ru")).toBe("2.0 КБ");
    expect(formatGiB(264344179322, "en")).toBe("246.19 GB");
    expect(formatGiB(2313833653916, "ru")).toBe("2154.93 ГБ");
    expect(formatDuration(1000, 4661)).toBe("01:01:01");
  });

  it("detects country flag codes from profile names", () => {
    expect(detectFlagCode("Frankfurt #1")).toBe("de");
    expect(detectFlagCode("Netherlands-02")).toBe("nl");
    expect(detectFlagCode("Custom Server")).toBe("");
  });
});

describe("ModalDialog accessibility", () => {
  it("renders native <dialog> without redundant role=dialog or aria-modal", () => {
    const onClose = vi.fn();
    render(
      <ModalDialog open={true} onClose={onClose} title="Test Modal">
        <p>Modal content</p>
      </ModalDialog>,
    );
    const dlg = document.querySelector("dialog");
    expect(dlg).toBeTruthy();
    expect(dlg?.hasAttribute("open")).toBe(true);
    expect(dlg?.getAttribute("role")).toBeNull();
    expect(dlg?.getAttribute("aria-modal")).toBeNull();
    expect(screen.getByRole("heading", { level: 1, name: "Test Modal" })).toBeInTheDocument();
  });
});

describe("App English default, explanations & settings validation", () => {
  it("renders all main sections in English by default with zero hardcoded Russian", () => {
    const { container } = render(<App />);
    expect(screen.getAllByRole("button", { name: "Connect" }).length).toBeGreaterThanOrEqual(2);
    expect(/[А-Яа-яЁё]/.test(container.textContent || "")).toBe(false);

    for (const navLabel of ["Profiles", "Servers & Deploy", "Diagnostics", "Split Routing", "Logs"]) {
      fireEvent.click(screen.getByRole("button", { name: navLabel }));
      expect(/[А-Яа-яЁё]/.test(container.textContent || "")).toBe(false);
    }

    fireEvent.click(screen.getByRole("button", { name: "Diagnostics" }));
    expect(screen.getByRole("tab", { name: /Full NetDiag/i })).toHaveAttribute(
      "aria-selected",
      "true",
    );
  });

  it("renders descriptive settings explanations and catches invalid inputs", () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));

    // Confirm manual Save button was removed in favor of instant auto-save
    expect(screen.queryByRole("button", { name: /^Save$/i })).toBeNull();
    expect(screen.getByText(/Auto-saved/i)).toBeInTheDocument();

    expect(screen.getByText(/^Disabled by default$/i)).toBeInTheDocument();
    expect(screen.getByText("AnarogTheDragon/BetterPWDTT")).toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/not configured/i)).toBeNull();
    expect(screen.getByText(/Current version:/i)).toBeInTheDocument();
    expect(screen.getByText(/Latest version on GitHub:/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check Now/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Open GitHub Page/i })).toBeInTheDocument();
    expect(screen.getByText(/Parallel TURN streams/i)).toBeInTheDocument();
    expect(screen.getByText(/Disguises VPN packets as WebRTC/i)).toBeInTheDocument();

    const workersInput = screen.getByLabelText(/Minimum Workers/i);
    fireEvent.change(workersInput, { target: { value: "500" } });
    fireEvent.blur(workersInput);
    expect(workersInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText(/Workers must be an integer between 1 and 64/i)).toBeInTheDocument();

    const socksInput = screen.getByLabelText(/SOCKS5 Listen Address/i);
    fireEvent.change(socksInput, { target: { value: "invalid" } });
    fireEvent.blur(socksInput);
    expect(socksInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText(/Enter a valid host:port address/i)).toBeInTheDocument();

    // Verify grouped UDP & DoH DNS options and custom resolver validation
    const dnsSelect = screen.getByLabelText(/DNS for VK/i) as HTMLSelectElement;
    expect(screen.getByRole("option", { name: "Yandex DoH" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Cloudflare DoH" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "AdGuard DNS" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Quad9 DoH" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check DNS/i })).toBeInTheDocument();

    fireEvent.change(dnsSelect, { target: { value: "doh-cloudflare" } });
    expect(screen.getByText(/cloudflare-dns\.com · 1\.1\.1\.1 · DoH HTTPS/i)).toBeInTheDocument();

    fireEvent.change(dnsSelect, { target: { value: "custom" } });
    const customDnsInput = screen.getByLabelText(/Custom UDP DNS Server/i);
    fireEvent.blur(customDnsInput);
    expect(customDnsInput).toHaveAttribute("aria-invalid", "true");
  });

  it("renders subscription expiry, traffic bar, and per-profile device quota with unbind button", async () => {
    const spy = vi
      .spyOn(api.profiles, "FetchProfileStatuses")
      .mockResolvedValue({
        "p-de": {
          active: true,
          maxDevices: 13,
          boundDevices: 10,
          activeDevices: 1,
          ownDeviceId: "win-abc",
          isCurrentBound: true,
          expiresAt: 1816191955,
        },
      });

    render(
      <ProfilesPage
        lang="en"
        settings={{
          theme: "dark",
          language: "en",
          minimizeToTray: true,
          startMinimized: false,
          autoStart: false,
          autoConnect: false,
          verboseLogs: false,
          logsAutoScroll: true,
          activeProfileId: "p-de",
          activeGroupId: "sub-1",
          mode: "vpn",
          noDtls: false,
          obfsMode: "audio",
          turnTransport: "udp",
          turnHosts: "",
          turnPort: "",
          vkAuthMode: "teams",
          vkAnonPath: "vkcalls",
          captchaMode: "auto",
          workers: 1,
          accountPerHash: 2,
          goDns: "yandex",
          dnsFallback: [],
          customDns: "",
      blockOutsideDns: false,
          socksAddr: "127.0.0.1:1080",
          socksAuth: false,
          socksUser: "",
          socksPass: "",
          setSystemProxy: false,
          diagAuto: true,
          connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
          defaultDirectPort: 56003,
          defaultRawPort: 56004,
          bypassMode: "all",
          bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
          updateCheckEnabled: false,
          updateRepo: "AnarogTheDragon/BetterPWDTT",
          lastUpdateCheckAt: 0,
        }}
        profiles={[
          {
            id: "p-de",
            name: "Germany",
            groupId: "sub-1",
            serverAddr: "rtc-de.tehdom.info:56000",
            password: "pw",
            hashes: ["h1"],
            workers: 16,
            rawPort: 0,
            directPort: 0,
            diagKey: "",
            adminPort: 56002,
            adminPin: "",
            modeOverride: "",
            obfsOverride: "",
            noDtlsOverride: "",
            subscriptionId: "s-1",
            sortOrder: 0,
            lastLatencyMs: 32,
            createdAt: 1,
            updatedAt: 1,
          },
        ]}
        groups={[
          {
            id: "sub-1",
            name: "DarkBit VPN",
            subscriptionId: "s-1",
            subscriptionUrl: "https://sub.example.com/sub.json",
            collapsed: false,
            sortOrder: 0,
          },
        ]}
        subscriptions={[
          {
            id: "s-1",
            name: "DarkBit VPN",
            url: "https://sub.example.com/sub.json",
            groupId: "sub-1",
            updatedAt: 1765847040,
            profileCount: 1,
            lastError: "",
            description: "",
            uploadBytes: 0,
            downloadBytes: 264344179322,
            totalBytes: 2313833653916,
            expireAt: 1816191955,
            updateIntervalHours: 1,
          },
        ]}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "teams",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        onRefresh={async () => {}}
        onToast={() => {}}
        importOpen={false}
        setImportOpen={() => {}}
        initialImportText=""
      />,
    );

    expect(screen.getAllByText("DarkBit VPN").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Valid until/i)).toBeInTheDocument();
    expect(screen.getByText(/Traffic: 246\.19 GB of 2154\.93 GB/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/Slots: 10 of 13/i)).toBeInTheDocument();
    });
    expect(
      screen.getByRole("button", { name: /Unbind this PC from server slot/i }),
    ).toBeInTheDocument();
    spy.mockRestore();
  });

  it("remembers verbose debug logging and auto-scroll state across tabs and persists via backend", async () => {
    const prefSpy = vi.spyOn(api.settings, "SetLogPreferences").mockResolvedValue({
      ...({
        theme: "dark",
        language: "en",
        minimizeToTray: true,
        startMinimized: false,
        autoStart: false,
        autoConnect: false,
        verboseLogs: true,
        logsAutoScroll: false,
        activeProfileId: "",
        activeGroupId: "default",
        mode: "vpn",
        noDtls: false,
        obfsMode: "audio",
        turnTransport: "udp",
        turnHosts: "",
        turnPort: "",
        vkAuthMode: "teams",
        vkAnonPath: "vkcalls",
        captchaMode: "auto",
        workers: 1,
        accountPerHash: 2,
        goDns: "yandex",
        dnsFallback: ["77.88.8.8", "1.1.1.1"],
        customDns: "",
      blockOutsideDns: false,
        socksAddr: "127.0.0.1:1080",
        socksAuth: false,
        socksUser: "",
        socksPass: "",
        setSystemProxy: false,
        diagAuto: true,
        connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
        defaultDirectPort: 56003,
        defaultRawPort: 56004,
        bypassMode: "all",
        bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
        updateCheckEnabled: false,
        updateRepo: "AnarogTheDragon/BetterPWDTT",
        lastUpdateCheckAt: 0,
      } as const),
    });

    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Logs" }));

    expect(screen.queryByRole("button", { name: "DEBUG" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "WARNING" })).toBeInTheDocument();
    const autoScrollCb = screen.getByLabelText("Auto-scroll") as HTMLInputElement;
    const verboseCb = screen.getByLabelText("Debug") as HTMLInputElement;
    expect(autoScrollCb.checked).toBe(true);
    expect(verboseCb.checked).toBe(false);

    fireEvent.click(autoScrollCb);
    expect(prefSpy).toHaveBeenCalledWith(false, false);

    fireEvent.click(verboseCb);
    expect(prefSpy).toHaveBeenLastCalledWith(true, false);

    // Switch away to Settings and verify Settings reflects the remembered state, then switch back to Logs
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    const settingsVerbose = screen.getByLabelText(/Debug mode/i) as HTMLInputElement;
    const settingsAutoScroll = screen.getByLabelText(/Remember auto-scroll in Logs/i) as HTMLInputElement;
    expect(settingsVerbose.checked).toBe(true);
    expect(settingsAutoScroll.checked).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Logs" }));
    expect((screen.getByLabelText("Auto-scroll") as HTMLInputElement).checked).toBe(false);
    expect((screen.getByLabelText("Debug") as HTMLInputElement).checked).toBe(true);

    prefSpy.mockRestore();
  });

  it("opens log folder and shows dismissible notifications region toast for long bug-report paths", async () => {
    const openLogsSpy = vi.spyOn(api.settings, "OpenLogsFolder").mockImplementation(
      () =>
        Object.assign(Promise.resolve(), {
          cancel: () => {},
          cancelOn: () => {},
        }) as unknown as ReturnType<typeof api.settings.OpenLogsFolder>,
    );
    const longPath =
      "C:\\Users\\anarogpc\\AppData\\Roaming\\BetterPWDTT\\logs\\bugreport-16-12-2026_11-52-50.txt";
    const bugSpy = vi.spyOn(api.settings, "SaveBugReport").mockImplementation(
      () =>
        Object.assign(Promise.resolve(longPath), {
          cancel: () => {},
          cancelOn: () => {},
        }) as unknown as ReturnType<typeof api.settings.SaveBugReport>,
    );

    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Logs" }));

    const openFolderBtn = screen.getByRole("button", { name: /Open log folder/i });
    fireEvent.click(openFolderBtn);
    await waitFor(() => {
      expect(openLogsSpy).toHaveBeenCalledTimes(1);
    });

    const bugBtn = screen.getByRole("button", { name: /Save Bug Report/i });
    fireEvent.click(bugBtn);
    const region = await screen.findByRole("region", { name: "Notifications" });
    expect(region).toHaveTextContent(longPath);

    const closeBtn = screen.getByRole("button", { name: "Close" });
    fireEvent.click(closeBtn);
    await waitFor(() => {
      expect(screen.queryByRole("region", { name: "Notifications" })).toBeNull();
    });

    openLogsSpy.mockRestore();
    bugSpy.mockRestore();
  });

  it("renders Connect sliders, obfuscation, Account warnings/status, and instant Settings -> Connect sync", async () => {
    const saveSpy = vi.spyOn(api.settings, "SaveSettings").mockImplementation((s) =>
      Object.assign(Promise.resolve(s), {
        cancel: () => {},
        cancelOn: () => {},
      }) as unknown as ReturnType<typeof api.settings.SaveSettings>,
    );

    render(<App />);

    // Default Teams mode on Connect shows Power (Threads) slider & Teams description
    const powerSlider = screen.getByLabelText(/Power \(Threads\)/i) as HTMLInputElement;
    expect(powerSlider.min).toBe("9");
    expect(powerSlider.max).toBe("54");
    expect(screen.getByText(/Calls to be created: 2/i)).toBeInTheDocument();
    expect(screen.getByText(/No setup needed: no call links and no VK sign-in required/i)).toBeInTheDocument();

    // Switch VK Auth to Account right on Connect -> shows 1..9 slider (8 recommended), burner warning & VK auth status
    fireEvent.click(screen.getByRole("radio", { name: "Account" }));
    await waitFor(() => {
      expect(screen.getByLabelText(/Threads \(1 call\)/i)).toBeInTheDocument();
    });
    const accSlider = screen.getByLabelText(/Threads \(1 call\)/i) as HTMLInputElement;
    expect(accSlider.min).toBe("1");
    expect(accSlider.max).toBe("9");
    expect(accSlider.value).toBe("8");
    expect(screen.getByText(/Use a separate burner VK account/i)).toBeInTheDocument();
    expect(screen.getByText(/Not signed in/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sign in to VK/i })).toBeInTheDocument();

    // Moving slider to 9 triggers 9/9 headroom caution text
    fireEvent.change(accSlider, { target: { value: "9" } });
    expect(screen.getByText(/9 threads \(1 call\) leaves no safety reserve/i)).toBeInTheDocument();

    // Change VK Auth back to VK Links (last option) & Tunnel Mode to SOCKS5 via Settings and verify Connect immediately reflects both;
    // also verify VK Links is selectable (never removed) and shows an out-of-service warning banner
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    const vkAuthSelect = screen.getByLabelText(/VK Auth Mode/i) as HTMLSelectElement;
    const optionValues = Array.from(vkAuthSelect.options).map((o) => o.value);
    expect(optionValues).toEqual(["teams", "account", "anonymous"]);
    const anonOpt = screen.getByRole("option", { name: /VK Links/i }) as HTMLOptionElement;
    expect(anonOpt.disabled).toBe(false);
    fireEvent.change(vkAuthSelect, { target: { value: "anonymous" } });
    expect(screen.getByText(/may not work right now while VK blocks anonymous calls/i)).toBeInTheDocument();
    const modeSelect = screen.getByLabelText(/Default Tunnel Mode/i) as HTMLSelectElement;
    fireEvent.change(modeSelect, { target: { value: "socks" } });

    await waitFor(() => {
      expect(saveSpy).toHaveBeenCalled();
    });

    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    const vkLinksRadio = screen.getByRole("radio", { name: "VK Links" });
    expect(vkLinksRadio).toBeChecked();
    expect(vkLinksRadio).not.toBeDisabled();
    expect(screen.getByRole("radio", { name: "SOCKS5" })).toBeChecked();
    expect(screen.getByText(/uses your own VK call links anonymously/i)).toBeInTheDocument();
    expect(screen.getByText(/may not work right now while VK blocks anonymous calls/i)).toBeInTheDocument();

    saveSpy.mockRestore();
  });

  it("enforces profile server overrides visually on Connect and warns on missing hashes", () => {
    render(
      <ConnectPage
        lang="en"
        settings={{
          theme: "dark",
          language: "en",
          minimizeToTray: true,
          startMinimized: false,
          autoStart: false,
          autoConnect: false,
          verboseLogs: false,
          logsAutoScroll: true,
          activeProfileId: "p-ovr",
          activeGroupId: "default",
          mode: "vpn",
          noDtls: false,
          obfsMode: "audio",
          turnTransport: "udp",
          turnHosts: "",
          turnPort: "",
          vkAuthMode: "anonymous",
          vkAnonPath: "vkcalls",
          captchaMode: "auto",
          workers: 18,
          accountPerHash: 8,
          goDns: "yandex",
          dnsFallback: ["77.88.8.8", "1.1.1.1"],
          customDns: "",
      blockOutsideDns: false,
          socksAddr: "127.0.0.1:1080",
          socksAuth: false,
          socksUser: "",
          socksPass: "",
          setSystemProxy: false,
          diagAuto: true,
          connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
          defaultDirectPort: 56003,
          defaultRawPort: 56004,
          bypassMode: "all",
          bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
          updateCheckEnabled: false,
          updateRepo: "AnarogTheDragon/BetterPWDTT",
          lastUpdateCheckAt: 0,
        }}
        profiles={[
          {
            id: "p-ovr",
            name: "Germany [Server]",
            groupId: "default",
            serverAddr: "rtc-de.example.com:56000",
            password: "pw",
            hashes: [],
            workers: 18,
            rawPort: 56004,
            directPort: 56003,
            diagKey: "",
            adminPort: 56002,
            adminPin: "",
            modeOverride: "rawtun",
            obfsOverride: "video",
            noDtlsOverride: "true",
            subscriptionId: "",
            sortOrder: 0,
            lastLatencyMs: 22,
            createdAt: 1,
            updatedAt: 1,
          },
        ]}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "anonymous",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        vkAuth={{
          loggedIn: false,
          lastLoginAt: 0,
          accountId: 0,
          accountName: "",
          captchaPending: false,
          captchaMode: "",
          accountJoinPending: false,
          accountJoinLink: "",
        }}
        onUpdateSettings={async () => {}}
        onOpenImport={() => {}}
        onToast={() => {}}
      />,
    );

    expect(screen.getAllByText(/Server override/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("radio", { name: "Raw-IP" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "Raw-IP" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "Video" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "Video" })).toBeDisabled();
    expect(screen.getByText(/Active profile has 0 VK hashes/i)).toBeInTheDocument();
  });

  it("renders TURN transport as UDP/TCP radio buttons on Connect and updates settings", async () => {
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      defaultDirectPort: 56003,
      defaultRawPort: 56004,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };

    render(
      <ConnectPage
        lang="en"
        settings={baseSettings}
        profiles={[]}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "teams",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        vkAuth={{
          loggedIn: false,
          lastLoginAt: 0,
          accountId: 0,
          accountName: "",
          captchaPending: false,
          captchaMode: "",
          accountJoinPending: false,
          accountJoinLink: "",
        }}
        onUpdateSettings={onUpdateSettings}
        onOpenImport={() => {}}
        onToast={() => {}}
      />,
    );

    expect(screen.queryByRole("checkbox", { name: /TURN TCP/i })).toBeNull();
    const udpRadio = screen.getByRole("radio", { name: "UDP" });
    const tcpRadio = screen.getByRole("radio", { name: "TCP" });
    expect(udpRadio).toBeChecked();
    expect(tcpRadio).not.toBeChecked();

    // Direct No-DTLS works across both UDP and TCP TURN transport and carries clear explanation
    const noDtlsCb = screen.getByRole("checkbox", { name: /Direct No-DTLS/i });
    expect(noDtlsCb).not.toBeDisabled();
    expect(
      screen.getByText(/applies cleanly with both UDP and TCP TURN transport/i),
    ).toBeInTheDocument();

    fireEvent.click(tcpRadio);
    expect(onUpdateSettings).toHaveBeenCalledWith(
      expect.objectContaining({ turnTransport: "tcp" }),
    );
  });

  it("keeps Direct No-DTLS enabled when TURN transport is TCP in disconnected mode and warns on legacy anonymous setting", () => {
    render(
      <ConnectPage
        lang="en"
        settings={{
          theme: "dark",
          language: "en",
          minimizeToTray: true,
          startMinimized: false,
          autoStart: false,
          autoConnect: false,
          verboseLogs: false,
          logsAutoScroll: true,
          activeProfileId: "",
          activeGroupId: "default",
          mode: "vpn",
          noDtls: true,
          obfsMode: "audio",
          turnTransport: "tcp",
          turnHosts: "",
          turnPort: "",
          vkAuthMode: "anonymous",
          vkAnonPath: "vkcalls",
          captchaMode: "auto",
          workers: 18,
          accountPerHash: 8,
          goDns: "yandex",
          dnsFallback: ["77.88.8.8", "1.1.1.1"],
          customDns: "",
      blockOutsideDns: false,
          socksAddr: "127.0.0.1:1080",
          socksAuth: false,
          socksUser: "",
          socksPass: "",
          setSystemProxy: false,
          diagAuto: true,
          connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
          defaultDirectPort: 56003,
          defaultRawPort: 56004,
          bypassMode: "all",
          bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
          updateCheckEnabled: false,
          updateRepo: "AnarogTheDragon/BetterPWDTT",
          lastUpdateCheckAt: 0,
        }}
        profiles={[]}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "anonymous",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        vkAuth={{
          loggedIn: false,
          lastLoginAt: 0,
          accountId: 0,
          accountName: "",
          captchaPending: false,
          captchaMode: "",
          accountJoinPending: false,
          accountJoinLink: "",
        }}
        onUpdateSettings={async () => {}}
        onOpenImport={() => {}}
        onToast={() => {}}
      />,
    );

    expect(screen.getByRole("radio", { name: "TCP" })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /Direct No-DTLS/i })).not.toBeDisabled();
    expect(screen.getByRole("note")).toHaveTextContent(
      /may not work right now while VK blocks anonymous calls/i,
    );
  });

  it("allows live & next-reconnect edits across Connect, Bypass, Logs, and Settings while connected and auto-saves Split Routing without a Save button", async () => {
    const activeTunnel = {
      state: "connected",
      profileId: "p-1",
      profileName: "DE",
      serverAddr: "rtc-de.example.com:56000",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 18,
      bytesUp: 100,
      bytesDown: 200,
      upBps: 10,
      downBps: 20,
      connectedSince: 1000,
      pendingReconnect: false,
    };
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "p-1",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "tcp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      bypassMode: "exclude",
      bypassRules: "1.1.1.1",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const vkAuth = {
      loggedIn: false,
      lastLoginAt: 0,
      accountId: 0,
      accountName: "",
      captchaPending: false,
      captchaMode: "",
      accountJoinPending: false,
      accountJoinLink: "",
    };

    const connectUpdateSpy = vi.fn(async () => {});
    const { unmount } = render(
      <ConnectPage
        lang="en"
        settings={baseSettings}
        profiles={[
          {
            id: "p-1",
            name: "DE",
            groupId: "default",
            serverAddr: "rtc-de.example.com:56000",
            password: "pw",
            hashes: [],
            workers: 18,
            directPort: 0,
            rawPort: 0,
            diagKey: "",
            adminPort: 0,
            adminPin: "",
            modeOverride: "",
            obfsOverride: "",
            noDtlsOverride: "",
            subscriptionId: "",
            sortOrder: 0,
            lastLatencyMs: 0,
            createdAt: 1,
            updatedAt: 1,
          },
        ]}
        tunnel={activeTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={connectUpdateSpy}
        onOpenImport={() => {}}
        onToast={() => {}}
      />,
    );
    expect(screen.getByRole("radio", { name: "UDP" })).not.toBeDisabled();
    expect(screen.getByRole("radio", { name: "TCP" })).not.toBeDisabled();
    expect(screen.getByRole("radio", { name: "WireGuard" })).not.toBeDisabled();
    expect(screen.getByRole("checkbox", { name: /Direct No-DTLS/i })).not.toBeDisabled();
    expect(screen.getByLabelText(/Power \(Threads\)/i)).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Update Subscriptions/i })).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Check \/ Ping/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("radio", { name: "UDP" }));
    expect(connectUpdateSpy).toHaveBeenCalledWith(expect.objectContaining({ turnTransport: "udp" }));
    unmount();

    const bypassUpdateSpy = vi.fn(async () => {});
    const bypassView = render(
      <BypassPage
        lang="en"
        settings={baseSettings}
        tunnel={activeTunnel}
        onUpdateSettings={bypassUpdateSpy}
        onToast={() => {}}
      />,
    );
    expect(screen.queryByRole("button", { name: /Save Routing Rules/i })).toBeNull();
    expect(screen.getByRole("radio", { name: /Route all traffic/i })).not.toBeDisabled();
    const rulesBox = screen.getByRole("textbox", { name: /^Rules \(one per line/i });
    expect(rulesBox).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Test & Resolve Rules/i })).not.toBeDisabled();
    fireEvent.change(rulesBox, { target: { value: "1.1.1.1\nmy-bank.ru" } });
    fireEvent.blur(rulesBox);
    await waitFor(() => {
      expect(bypassUpdateSpy).toHaveBeenCalledWith(
        expect.objectContaining({ bypassRules: "1.1.1.1\nmy-bank.ru" }),
      );
    });
    bypassView.unmount();

    const logsView = render(
      <LogsPage
        lang="en"
        logs={[]}
        verboseLogs={false}
        autoScroll={true}
        onUpdateLogPrefs={async () => {}}
        onClearLogs={async () => {}}
        onToast={() => {}}
      />,
    );
    expect(screen.getByLabelText("Auto-scroll")).not.toBeDisabled();
    expect(screen.getByLabelText("Debug")).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Open log folder/i })).not.toBeDisabled();
    logsView.unmount();

    render(
      <SettingsPage
        lang="en"
        settings={baseSettings}
        tunnel={activeTunnel}
        appInfo={null}
        vkAuth={vkAuth}
        updateResult={null}
        onUpdateResult={() => {}}
        onUpdateSettings={async () => {}}
        onResetSettings={async () => {}}
        onRefreshAppInfo={async () => {}}
        onToast={() => {}}
      />,
    );
    expect(screen.getByText(/apply on next reconnect/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Color Theme/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/Interface Language/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/TURN Relay Transport/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/Minimum Workers/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/DNS for VK/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/SOCKS5 Listen Address/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/Auto-start with Windows/i)).not.toBeDisabled();
    expect(screen.getByLabelText(/Check for updates automatically on startup/i)).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Reset Defaults/i })).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Open Config Folder/i })).not.toBeDisabled();
    expect(screen.getByRole("button", { name: /Open GitHub Page/i })).not.toBeDisabled();
  });

  it("locks Diagnostics tools while tunnel is active and uses Account/Anonymous (never Teams) for Check VK Hashes", async () => {
    const activeTunnel = {
      state: "connected",
      profileId: "p-1",
      profileName: "DE",
      serverAddr: "rtc-de.example.com:56000",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 18,
      bytesUp: 0,
      bytesDown: 0,
      upBps: 0,
      downBps: 0,
      connectedSince: 1000,
    };
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "p-1",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      defaultDirectPort: 56003,
      defaultRawPort: 56004,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const vkLoggedOut = {
      loggedIn: false,
      lastLoginAt: 0,
      accountId: 0,
      accountName: "",
      captchaPending: false,
      captchaMode: "",
      accountJoinPending: false,
      accountJoinLink: "",
    };

    const lockedView = render(
      <DiagnosticsPage
        lang="en"
        settings={baseSettings}
        profiles={[
          {
            id: "p-1",
            name: "DE",
            groupId: "default",
            serverAddr: "rtc-de.example.com:56000",
            password: "pw",
            hashes: ["abc12345"],
            workers: 18,
            rawPort: 0,
            directPort: 0,
            diagKey: "",
            adminPort: 56002,
            adminPin: "",
            modeOverride: "",
            obfsOverride: "",
            noDtlsOverride: "",
            subscriptionId: "",
            sortOrder: 0,
            lastLatencyMs: 0,
            createdAt: 1,
            updatedAt: 1,
          },
        ]}
        tunnel={activeTunnel}
        vkAuth={vkLoggedOut}
        onToast={() => {}}
      />,
    );
    expect(screen.getByRole("status")).toHaveTextContent(/Tunnel is active/i);
    expect(screen.getByRole("button", { name: /Start NetDiag/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("tab", { name: /Check VK Hashes/i }));
    expect(screen.getByRole("button", { name: /Verify Hashes/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("tab", { name: /DNS \/ DoH Probe/i }));
    expect(screen.getByRole("button", { name: /Test DNS/i })).toBeDisabled();
    lockedView.unmount();

    const checkSpy = vi.spyOn(api.diagnostics, "CheckHashes").mockImplementation(
      () =>
        Object.assign(
          Promise.resolve([
            {
              index: 0,
              hash: "abc12345",
              status: "auth",
              message:
                "Anonymous calls are disabled by VK — sign in via VK Account to check/use this hash (or use VK Teams without hashes)",
            },
          ]),
          { cancel: () => {}, cancelOn: () => {} },
        ) as unknown as ReturnType<typeof api.diagnostics.CheckHashes>,
    );

    render(
      <DiagnosticsPage
        lang="en"
        settings={baseSettings}
        profiles={[]}
        tunnel={{ ...activeTunnel, state: "disconnected" }}
        vkAuth={vkLoggedOut}
        onToast={() => {}}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: /Check VK Hashes/i }));
    fireEvent.change(screen.getByLabelText(/VK call links or hashes/i), {
      target: { value: "abc12345" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Verify Hashes/i }));

    await waitFor(() => {
      expect(checkSpy).toHaveBeenCalledWith("abc12345", "anonymous", "vkcalls", "auto");
    });
    expect(screen.getByText(/VK rejected anonymous hash verification/i)).toBeInTheDocument();
    checkSpy.mockRestore();
  });

  it("resolves Direct No-DTLS (56002) and Raw-IP (56003) ports by default and allows custom profile port editing", async () => {
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "p-sub",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "unified",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const subProfile = {
      id: "p-sub",
      name: "Германия [РУМОСТ]",
      groupId: "default",
      serverAddr: "rtc-de.tehdom.info:56000",
      password: "pw",
      hashes: [],
      workers: 16,
      rawPort: 0,
      directPort: 0,
      diagKey: "",
      adminPort: 56002,
      adminPin: "",
      modeOverride: "",
      obfsOverride: "",
      noDtlsOverride: "",
      subscriptionId: "sub-1",
      sortOrder: 0,
      lastLatencyMs: 0,
      createdAt: 1,
      updatedAt: 1,
    };

    expect(
      resolveEffectiveEndpoint(subProfile, baseSettings, "vpn", false).targetAddr,
    ).toBe("rtc-de.tehdom.info:56000");
    expect(
      resolveEffectiveEndpoint(subProfile, baseSettings, "vpn", true).targetAddr,
    ).toBe("rtc-de.tehdom.info:56002");
    expect(
      resolveEffectiveEndpoint(subProfile, baseSettings, "rawtun", false).targetAddr,
    ).toBe("rtc-de.tehdom.info:56003");

    const disconnectedTunnel = {
      state: "disconnected",
      profileId: "",
      profileName: "",
      serverAddr: "",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 0,
      bytesUp: 0,
      bytesDown: 0,
      upBps: 0,
      downBps: 0,
      connectedSince: 0,
      socksAddr: "",
      error: "",
    };
    const vkAuth = {
      loggedIn: false,
      lastLoginAt: 0,
      accountId: 0,
      accountName: "",
      captchaPending: false,
      captchaMode: "",
      accountJoinPending: false,
      accountJoinLink: "",
    };

    const view = render(
      <ConnectPage
        lang="en"
        settings={{ ...baseSettings, noDtls: true }}
        profiles={[subProfile]}
        tunnel={disconnectedTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={async () => {}}
        onOpenImport={() => {}}
        onToast={() => {}}
      />,
    );
    expect(screen.getByText("rtc-de.tehdom.info:56002")).toBeInTheDocument();
    expect(screen.getByText("Direct :56002")).toBeInTheDocument();

    view.rerender(
      <ConnectPage
        lang="en"
        settings={{ ...baseSettings, mode: "rawtun", noDtls: false }}
        profiles={[subProfile]}
        tunnel={disconnectedTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={async () => {}}
        onOpenImport={() => {}}
        onToast={() => {}}
      />,
    );
    expect(screen.getByText("rtc-de.tehdom.info:56003")).toBeInTheDocument();
    expect(screen.getByText("Raw-IP :56003")).toBeInTheDocument();

    const saveProfSpy = vi.spyOn(api.profiles, "SaveProfile").mockImplementation(
      (p) =>
        Object.assign(Promise.resolve(p), {
          cancel: () => {},
          cancelOn: () => {},
        }) as unknown as ReturnType<typeof api.profiles.SaveProfile>,
    );
    fireEvent.click(screen.getByRole("button", { name: /^Ports$/i }));
    fireEvent.change(screen.getByLabelText(/^DTLS Port/i), { target: { value: "56010" } });
    fireEvent.change(screen.getByLabelText(/^Direct No-DTLS Port/i), {
      target: { value: "56012" },
    });
    fireEvent.change(screen.getByLabelText(/^Raw-IP Port/i), {
      target: { value: "56013" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Save$/i }));

    await waitFor(() => {
      expect(saveProfSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          serverAddr: "rtc-de.tehdom.info:56010",
          directPort: 56012,
          rawPort: 56013,
        }),
      );
    });
    saveProfSpy.mockRestore();
  });

  it("refreshes all subscriptions from Connect tab header", async () => {
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "p1",
      activeGroupId: "sub-1",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 2,
      goDns: "yandex",
      dnsFallback: [],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const subProfile = {
      id: "p1",
      name: "Germany",
      groupId: "sub-1",
      subscriptionId: "sub-1",
      serverAddr: "rtc-de.example.com:56000",
      directPort: 0,
      rawPort: 0,
      password: "pw",
      hashes: [],
      modeOverride: "",
      noDtlsOverride: "",
      obfsOverride: "",
      turnTransportOverride: "",
      diagKey: "",
      workers: 18,
      adminPort: 0,
      adminPin: "",
      deviceBound: true,
      sortOrder: 0,
      lastLatencyMs: 0,
      createdAt: 1,
      updatedAt: 1,
    };
    const disconnectedTunnel = {
      state: "disconnected",
      profileId: "",
      profileName: "",
      serverAddr: "",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 0,
      bytesUp: 0,
      bytesDown: 0,
      upBps: 0,
      downBps: 0,
      connectedSince: 0,
      socksAddr: "",
      error: "",
    };
    const vkAuth = {
      loggedIn: false,
      lastLoginAt: 0,
      accountId: 0,
      accountName: "",
      captchaPending: false,
      captchaMode: "",
      accountJoinPending: false,
      accountJoinLink: "",
    };

    const toastFn = vi.fn();
    const refreshProfilesFn = vi.fn(async () => {});
    const refreshAllSpy = vi.spyOn(api.profiles, "RefreshAllSubscriptions").mockImplementation(
      () =>
        Object.assign(
          Promise.resolve({ added: 1, updated: 2, removed: 0, groupId: "sub-1", profiles: [subProfile], error: "" }),
          { cancel: () => {}, cancelOn: () => {} },
        ) as unknown as ReturnType<typeof api.profiles.RefreshAllSubscriptions>,
    );

    const view = render(
      <ConnectPage
        lang="en"
        settings={baseSettings}
        profiles={[subProfile]}
        subscriptionsCount={0}
        tunnel={disconnectedTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={async () => {}}
        onRefreshProfiles={refreshProfilesFn}
        onOpenImport={() => {}}
        onToast={toastFn}
      />,
    );

    // Zero subscriptions shows immediate guidance without calling backend
    fireEvent.click(screen.getByRole("button", { name: /Update Subscriptions/i }));
    expect(refreshAllSpy).not.toHaveBeenCalled();
    expect(toastFn).toHaveBeenCalledWith(expect.stringMatching(/No saved subscriptions found/i));

    // When subscriptions exist, clicks trigger RefreshAllSubscriptions + parent refresh + toast
    view.rerender(
      <ConnectPage
        lang="en"
        settings={baseSettings}
        profiles={[subProfile]}
        subscriptionsCount={1}
        tunnel={disconnectedTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={async () => {}}
        onRefreshProfiles={refreshProfilesFn}
        onOpenImport={() => {}}
        onToast={toastFn}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Update Subscriptions/i }));
    await waitFor(() => {
      expect(refreshAllSpy).toHaveBeenCalledTimes(1);
      expect(refreshProfilesFn).toHaveBeenCalledTimes(1);
      expect(toastFn).toHaveBeenCalledWith("Subscriptions updated: +1 / 2");
    });
    refreshAllSpy.mockImplementationOnce(
      () =>
        Object.assign(
          Promise.resolve({ added: 2, updated: 1, removed: 3, groupId: "sub-1", profiles: [subProfile], error: "" }),
          { cancel: () => {}, cancelOn: () => {} },
        ) as unknown as ReturnType<typeof api.profiles.RefreshAllSubscriptions>,
    );
    fireEvent.click(screen.getByRole("button", { name: /Update Subscriptions/i }));
    await waitFor(() => {
      expect(toastFn).toHaveBeenCalledWith("Subscriptions updated: +2 / 1 / -3");
    });
    refreshAllSpy.mockRestore();
  });

  it("toggles 15s auto-disconnect on connect timeout immediately in Settings", async () => {
    const saveFn = vi.fn(async (next) => next);
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "",
      activeGroupId: "",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 2,
      goDns: "yandex",
      dnsFallback: [],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };

    render(
      <SettingsPage
        lang="en"
        settings={baseSettings}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "teams",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
          socksAddr: "",
          error: "",
        }}
        vkAuth={{
          loggedIn: false,
          lastLoginAt: 0,
          accountId: 0,
          accountName: "",
          captchaPending: false,
          captchaMode: "",
          accountJoinPending: false,
          accountJoinLink: "",
        }}
        appInfo={{
          version: "2.0.11",
          configDir: "C:\\AppData\\BetterPWDTT",
          isAdmin: true,
          deviceId: "dev-1",
          uriRegistered: true,
          autoStart: false,
          githubRepo: "AnarogTheDragon/BetterPWDTT",
          githubUrl: "https://github.com/AnarogTheDragon/BetterPWDTT",
        }}
        updateResult={null}
        onUpdateResult={() => {}}
        onUpdateSettings={saveFn}
        onResetSettings={async () => {}}
        onRefreshAppInfo={async () => {}}
        onToast={() => {}}
      />,
    );

    const toggle = screen.getByLabelText(/Auto-disconnect on connect timeout \(15s\)/i) as HTMLInputElement;
    expect(toggle.checked).toBe(true);
    fireEvent.click(toggle);
    await waitFor(() => {
      expect(saveFn).toHaveBeenCalledWith(expect.objectContaining({ connectTimeoutEnabled: false }));
    });
  });

  it("renders VPS IP/DNS guidance and shows deploy failure output on ServersPage", async () => {
    const deploySpy = vi.spyOn(api.servers, "DeployServer").mockImplementation(
      () =>
        Object.assign(Promise.reject(new Error("Process exited with status 2 — [✗] Unsupported distro")), {
          cancel: () => {},
          cancelOn: () => {},
        }) as unknown as ReturnType<typeof api.servers.DeployServer>,
    );
    const toastFn = vi.fn();

    render(
      <ServersPage
        lang="en"
        servers={[
          {
            id: "srv-1",
            name: "Test VPS",
            ip: "203.0.113.10",
            sshPort: "22",
            sshLogin: "root",
            sshUseKey: false,
            sshPassword: "pw",
            sshPrivateKey: "",
            sshKeyPassphrase: "",
            knownHostKeyFp: "",
            adminPassword: "",
            adminApiToken: "",
            adminCertPin: "",
            adminPort: 56002,
            adminId: "",
            botToken: "",
            manualPortsEnabled: false,
            dtlsPort: 56000,
            wgPort: 56001,
            directPort: 56002,
            rawPort: 56003,
            dns1: "1.1.1.1",
            dns2: "1.0.0.1",
            workers: 4,
            hashList: "",
            lastDeployStatus: "error: Process exited with status 2 — Unsupported distro",
            lastDeployAt: 1000,
            updatedAt: 1000,
          },
        ]}
        onRefresh={async () => {}}
        onToast={toastFn}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Add VPS/i }));
    expect(screen.getByText(/enter your server's public IPv4 address directly/i)).toBeInTheDocument();
    expect(screen.getByText(/Comma-separated IPv4 resolvers/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Cancel/i }));

    fireEvent.click(screen.getByRole("button", { name: /^Deploy$/i }));
    await waitFor(() => {
      expect(deploySpy).toHaveBeenCalledWith("srv-1");
      expect(toastFn).toHaveBeenCalledWith(expect.stringMatching(/Unsupported distro/));
    });
    deploySpy.mockRestore();
  });

  it("enables Russia Mode 1-click preset and quick toggle on BypassPage and ConnectPage", async () => {
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "p-1",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const disconnectedTunnel = {
      state: "disconnected",
      profileId: "",
      profileName: "",
      serverAddr: "",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 0,
      bytesUp: 0,
      bytesDown: 0,
      upBps: 0,
      downBps: 0,
      connectedSince: 0,
    };

    const updateSpy = vi.fn(async () => {});
    const toastFn = vi.fn();

    render(
      <BypassPage
        lang="en"
        settings={baseSettings}
        tunnel={disconnectedTunnel}
        onUpdateSettings={updateSpy}
        onToast={toastFn}
      />,
    );

    expect(screen.getByText(/How Split Routing & DNS Work/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Russia Mode \(RU Direct, Abroad via VPN\)/i }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          bypassMode: "exclude",
          bypassRuGeoIp: true,
        }),
      );
    });
  });

  it("warns on plain UDP Google/Cloudflare DNS and toggles Windows DNS leak protection in Settings", async () => {
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "google",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const updateSpy = vi.fn(async () => {});

    render(
      <SettingsPage
        lang="en"
        settings={baseSettings}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "teams",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        appInfo={null}
        vkAuth={{
          loggedIn: false,
          lastLoginAt: 0,
          accountId: 0,
          accountName: "",
          captchaPending: false,
          captchaMode: "",
          accountJoinPending: false,
          accountJoinLink: "",
        }}
        updateResult={null}
        onUpdateResult={() => {}}
        onUpdateSettings={updateSpy}
        onResetSettings={async () => {}}
        onRefreshAppInfo={async () => {}}
        onToast={() => {}}
      />,
    );

    expect(screen.getByText(/Russian ISPs widely intercept plain UDP\/53 queries/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Switch to Quad9 DoH/i }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(expect.objectContaining({ goDns: "doh-quad9" }));
    });

    const leakCheckbox = screen.getByLabelText(/Windows DNS Leak Protection/i);
    fireEvent.click(leakCheckbox);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(expect.objectContaining({ blockOutsideDns: true }));
    });
  });

  it("shows domain interception warning and 1-click Use IP action after VPS preflight check", async () => {
    const preflightSpy = vi.spyOn(api.servers, "PreflightServerHost").mockImplementation(
      () =>
        Object.assign(
          Promise.resolve({
            host: "de-vps.example.com",
            port: "22",
            isIp: false,
            systemIps: null,
            systemDnsErr: "no such host",
            dohIps: ["185.10.20.30"],
            dohProvider: "Quad9 DoH",
            dnsIntercepted: true,
            tcpReachable: true,
            tcpLatencyMs: 38,
            diagnosis: "dns_blocked",
            suggestedIp: "185.10.20.30",
            warning: "System DNS failed; Quad9 DoH resolved 185.10.20.30",
          }),
          { cancel: () => {}, cancelOn: () => {} },
        ) as unknown as ReturnType<typeof api.servers.PreflightServerHost>,
    );

    render(
      <ServersPage
        lang="en"
        servers={[]}
        onRefresh={async () => {}}
        onToast={() => {}}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Add VPS/i }));
    const hostInput = screen.getByLabelText(/VPS IP Address or Hostname/i) as HTMLInputElement;
    fireEvent.change(hostInput, { target: { value: "de-vps.example.com" } });

    expect(screen.getByText(/You entered a domain name/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Check Host/i }));

    await waitFor(() => {
      expect(preflightSpy).toHaveBeenCalledWith("de-vps.example.com", "22");
      expect(screen.getByText(/DNS interception detected/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Use IP 185\.10\.20\.30/i }));
    expect(hostInput.value).toBe("185.10.20.30");
    preflightSpy.mockRestore();
  });

  it("configures Subscriptions Auto-Update interval (3h/6h/12h/off) and startup toggle in Settings", async () => {
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const updateSpy = vi.fn(async () => {});

    render(
      <SettingsPage
        lang="en"
        settings={baseSettings}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "teams",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        appInfo={null}
        vkAuth={{
          loggedIn: false,
          lastLoginAt: 0,
          accountId: 0,
          accountName: "",
          captchaPending: false,
          captchaMode: "",
          accountJoinPending: false,
          accountJoinLink: "",
        }}
        updateResult={null}
        onUpdateResult={() => {}}
        onUpdateSettings={updateSpy}
        onResetSettings={async () => {}}
        onRefreshAppInfo={async () => {}}
        onToast={() => {}}
      />,
    );

    expect(screen.getByRole("radio", { name: /Every 3 hours/i })).toBeChecked();
    expect(screen.getByLabelText(/Update subscriptions on app startup/i)).toBeChecked();

    fireEvent.click(screen.getByRole("radio", { name: /Every 6 hours/i }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({ subAutoUpdateIntervalHours: 6 }),
      );
    });

    fireEvent.click(screen.getByLabelText(/Update subscriptions on app startup/i));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({ subAutoUpdateOnStartup: false }),
      );
    });

    const recoverCheckbox = screen.getByLabelText(/Auto-recover dead tunnel/i);
    expect(recoverCheckbox).toBeChecked();
    fireEvent.click(recoverCheckbox);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({ autoRecoverDeadTunnel: false }),
      );
    });
  });

  it("freezes Active Profile dropdown options while open and handles removed server picks gracefully", async () => {
    const fiProfile = {
      id: "p-fi",
      name: "Finland",
      groupId: "sub-1",
      serverAddr: "rtc-fi1.example.com:56000",
      password: "pw1",
      hashes: ["h1"],
      workers: 16,
      directPort: 0,
      rawPort: 0,
      diagKey: "",
      adminPort: 0,
      adminPin: "",
      modeOverride: "",
      obfsOverride: "",
      noDtlsOverride: "",
      subscriptionId: "sub-1",
      sortOrder: 0,
      lastLatencyMs: 0,
      createdAt: 1000,
      updatedAt: 1000,
    };
    const nlProfile = { ...fiProfile, id: "p-nl", name: "Netherlands", serverAddr: "rtc-nl1.example.com:56000", sortOrder: 1 };
    const lvProfile = { ...fiProfile, id: "p-lv", name: "Latvia", serverAddr: "rtc-lv1.example.com:56000", sortOrder: 0 };

    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "p-fi",
      activeGroupId: "sub-1",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "udp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      bypassMode: "all",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const disconnectedTunnel = {
      state: "disconnected",
      profileId: "",
      profileName: "",
      serverAddr: "",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 0,
      bytesUp: 0,
      bytesDown: 0,
      upBps: 0,
      downBps: 0,
      connectedSince: 0,
    };
    const vkAuth = {
      loggedIn: false,
      lastLoginAt: 0,
      accountId: 0,
      accountName: "",
      captchaPending: false,
      captchaMode: "",
      accountJoinPending: false,
      accountJoinLink: "",
    };

    const setActiveSpy = vi.spyOn(api.profiles, "SetActiveProfile");
    const toastFn = vi.fn();

    const view = render(
      <ConnectPage
        lang="en"
        settings={baseSettings}
        profiles={[fiProfile, nlProfile]}
        subscriptionsCount={1}
        tunnel={disconnectedTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={async () => {}}
        onOpenImport={() => {}}
        onToast={toastFn}
      />,
    );

    const selectEl = screen.getByLabelText(/Active Profile/i) as HTMLSelectElement;
    // User opens the dropdown -> snapshot freezes [Finland, Netherlands]
    fireEvent.focus(selectEl);

    // Background subscription update arrives removing Finland & Netherlands and leaving only Latvia
    view.rerender(
      <ConnectPage
        lang="en"
        settings={{ ...baseSettings, activeProfileId: "p-lv" }}
        profiles={[lvProfile]}
        subscriptionsCount={1}
        tunnel={disconnectedTunnel}
        vkAuth={vkAuth}
        onUpdateSettings={async () => {}}
        onOpenImport={() => {}}
        onToast={toastFn}
      />,
    );

    // While open, options stay frozen so the native menu never jumps under the user's cursor
    expect(selectEl.options).toHaveLength(2);
    expect(selectEl.options[1].text).toContain("Netherlands");

    // User clicks Netherlands (which was just removed) -> friendly toast, no broken SetActiveProfile call, list flushes to Latvia
    fireEvent.change(selectEl, { target: { value: "p-nl" } });
    expect(setActiveSpy).not.toHaveBeenCalled();
    expect(toastFn).toHaveBeenCalledWith(expect.stringMatching(/removed by a subscription update.*Latvia/i));
    expect(selectEl.options).toHaveLength(1);
    expect(selectEl.options[0].text).toContain("Latvia");

    setActiveSpy.mockRestore();
  });

  it("isolates Whitelist rules from Russia Mode / Bypass, clarifies mode rules behavior, and explains Test button", async () => {
    const starterSpy = vi
      .spyOn(api.diagnostics, "GetBlockedSitesPreset")
      .mockResolvedValue("youtube.com\ndiscord.com");
    const updateSpy = vi.fn(async () => {});
    const baseSettings = {
      theme: "dark",
      language: "en",
      minimizeToTray: true,
      startMinimized: false,
      autoStart: false,
      autoConnect: false,
      verboseLogs: false,
      logsAutoScroll: true,
      activeProfileId: "",
      activeGroupId: "default",
      mode: "vpn",
      noDtls: false,
      obfsMode: "audio",
      turnTransport: "tcp",
      turnHosts: "",
      turnPort: "",
      vkAuthMode: "teams",
      vkAnonPath: "vkcalls",
      captchaMode: "auto",
      workers: 18,
      accountPerHash: 8,
      goDns: "yandex",
      dnsFallback: ["77.88.8.8", "1.1.1.1"],
      customDns: "",
      blockOutsideDns: false,
      socksAddr: "127.0.0.1:1080",
      socksAuth: false,
      socksUser: "",
      socksPass: "",
      setSystemProxy: false,
      diagAuto: true,
      defaultDirectPort: 56002,
      defaultRawPort: 56003,
      connectTimeoutEnabled: true,
      autoRecoverDeadTunnel: true,
      bypassMode: "whitelist",
      bypassRules: "",
      whitelistRules: "",
      bypassRuGeoIp: false,
      subAutoUpdateIntervalHours: 3,
      subAutoUpdateOnStartup: true,
      updateCheckEnabled: false,
      updateRepo: "AnarogTheDragon/BetterPWDTT",
      lastUpdateCheckAt: 0,
    };
    const disconnectedTunnel = {
      state: "disconnected",
      profileId: "",
      profileName: "",
      serverAddr: "",
      mode: "vpn",
      vkAuthMode: "teams",
      activeWorkers: 0,
      bytesUp: 0,
      bytesDown: 0,
      upBps: 0,
      downBps: 0,
      connectedSince: 0,
    };

    render(
      <BypassPage
        lang="en"
        settings={baseSettings}
        tunnel={disconnectedTunnel}
        onUpdateSettings={updateSpy}
        onToast={() => {}}
      />,
    );

    // Every routing mode clearly explains what happens to the rules list below
    expect(screen.getByText(/Program completely ignores everything written in the rules list below/i)).toBeInTheDocument();
    expect(screen.getByText(/Everything written in the list below connects directly through your ISP/i)).toBeInTheDocument();
    expect(screen.getByText(/ONLY the websites and IPs written in the list below go through the VPN/i)).toBeInTheDocument();
    expect(screen.getByText(/safely previews resolved IPv4 addresses without connecting VPN/i)).toBeInTheDocument();

    // Load starter blocked sites list in Whitelist mode -> fills whitelistRules ONLY
    fireEvent.click(screen.getByRole("button", { name: /Load blocked sites starter list/i }));
    await waitFor(() => {
      expect((screen.getByRole("textbox", { name: /^Rules \(one per line/i }) as HTMLTextAreaElement).value).toBe(
        "youtube.com\ndiscord.com",
      );
    });

    // Switch to Russia Mode -> bypassRules stays clean (""), whitelistRules is preserved separately!
    fireEvent.click(screen.getByRole("button", { name: /Russia Mode \(RU Direct, Abroad via VPN\)/i }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          bypassMode: "exclude",
          bypassRuGeoIp: true,
          bypassRules: "",
          whitelistRules: "youtube.com\ndiscord.com",
        }),
      );
    });
    expect((screen.getByRole("textbox", { name: /^Rules \(one per line/i }) as HTMLTextAreaElement).value).toBe("");

    // Switch to All Traffic via VPN -> hides rules box and disables Test button cleanly
    fireEvent.click(screen.getByRole("radio", { name: /Route all traffic through VPN/i }));
    expect(screen.getByText(/completely ignores custom rules in this mode/i)).toBeInTheDocument();
    expect(screen.queryByRole("textbox", { name: /^Rules \(one per line/i })).toBeNull();
    expect(screen.getByRole("button", { name: /Test & Resolve Rules/i })).toBeDisabled();

    starterSpy.mockRestore();
  });

  it("renames Profiles Devices button to Server Slots with WCAG 1.4.13 hover and Escape tooltip", async () => {
    const fetchSpy = vi
      .spyOn(api.profiles, "FetchProfileStatuses")
      .mockResolvedValue({});

    render(
      <ProfilesPage
        lang="en"
        settings={{
          theme: "dark",
          language: "en",
          minimizeToTray: true,
          startMinimized: false,
          autoStart: false,
          autoConnect: false,
          verboseLogs: false,
          logsAutoScroll: true,
          activeProfileId: "",
          activeGroupId: "default",
          mode: "vpn",
          noDtls: false,
          obfsMode: "audio",
          turnTransport: "tcp",
          turnHosts: "",
          turnPort: "",
          vkAuthMode: "teams",
          vkAnonPath: "vkcalls",
          captchaMode: "auto",
          workers: 18,
          accountPerHash: 8,
          goDns: "yandex",
          dnsFallback: ["77.88.8.8", "1.1.1.1"],
          customDns: "",
          blockOutsideDns: false,
          socksAddr: "127.0.0.1:1080",
          socksAuth: false,
          socksUser: "",
          socksPass: "",
          setSystemProxy: false,
          diagAuto: true,
          defaultDirectPort: 56002,
          defaultRawPort: 56003,
          connectTimeoutEnabled: true,
          autoRecoverDeadTunnel: true,
          bypassMode: "all",
          bypassRules: "",
          whitelistRules: "",
          bypassRuGeoIp: false,
          subAutoUpdateIntervalHours: 3,
          subAutoUpdateOnStartup: true,
          updateCheckEnabled: false,
          updateRepo: "AnarogTheDragon/BetterPWDTT",
          lastUpdateCheckAt: 0,
        }}
        profiles={[]}
        groups={[]}
        subscriptions={[]}
        tunnel={{
          state: "disconnected",
          profileId: "",
          profileName: "",
          serverAddr: "",
          mode: "vpn",
          vkAuthMode: "teams",
          activeWorkers: 0,
          bytesUp: 0,
          bytesDown: 0,
          upBps: 0,
          downBps: 0,
          connectedSince: 0,
        }}
        onRefresh={async () => {}}
        onToast={() => {}}
        importOpen={false}
        setImportOpen={() => {}}
        initialImportText=""
      />,
    );

    const slotsBtn = screen.getByRole("button", { name: /Server Slots/i });
    const tipId = slotsBtn.getAttribute("aria-describedby");
    expect(tipId).toBeTruthy();
    const tipEl = document.getElementById(tipId!);
    expect(tipEl).toHaveTextContent(/Does not scan your PC or home network/i);
    expect(tipEl).toHaveAttribute("aria-hidden", "true");

    // Hover opens tooltip; Escape dismisses it without losing context
    fireEvent.mouseEnter(slotsBtn.parentElement!);
    expect(tipEl).toHaveAttribute("aria-hidden", "false");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(tipEl).toHaveAttribute("aria-hidden", "true");

    fetchSpy.mockRestore();
  });

  it("shows global Reconnect Now banner when tunnel.pendingReconnect is true and invokes Reconnect", async () => {
    const spies = [
      vi.spyOn(api.settings, "GetSettings").mockResolvedValue({
        theme: "dark",
        language: "en",
        minimizeToTray: true,
        startMinimized: false,
        autoStart: false,
        autoConnect: false,
        verboseLogs: false,
        logsAutoScroll: true,
        activeProfileId: "p-new",
        activeGroupId: "default",
        mode: "vpn",
        noDtls: false,
        obfsMode: "audio",
        turnTransport: "tcp",
        turnHosts: "",
        turnPort: "",
        vkAuthMode: "teams",
        vkAnonPath: "vkcalls",
        captchaMode: "auto",
        workers: 18,
        accountPerHash: 8,
        goDns: "yandex",
        dnsFallback: ["77.88.8.8", "1.1.1.1"],
        customDns: "",
        blockOutsideDns: false,
        socksAddr: "127.0.0.1:1080",
        socksAuth: false,
        socksUser: "",
        socksPass: "",
        setSystemProxy: false,
        diagAuto: true,
        defaultDirectPort: 56002,
        defaultRawPort: 56003,
        connectTimeoutEnabled: true,
        autoRecoverDeadTunnel: true,
        bypassMode: "all",
        bypassRules: "",
        whitelistRules: "",
        bypassRuGeoIp: false,
        subAutoUpdateIntervalHours: 3,
        subAutoUpdateOnStartup: true,
        updateCheckEnabled: false,
        updateRepo: "AnarogTheDragon/BetterPWDTT",
        lastUpdateCheckAt: 0,
      }),
      vi.spyOn(api.settings, "GetAppInfo").mockResolvedValue({
        version: "2.2.1",
        configDir: "C:\\Users\\test\\AppData\\Roaming\\BetterPWDTT",
        isAdmin: true,
        deviceId: "win-test",
        uriRegistered: true,
        autoStart: false,
        githubRepo: "AnarogTheDragon/BetterPWDTT",
        githubUrl: "https://github.com/AnarogTheDragon/BetterPWDTT",
      }),
      vi.spyOn(api.tunnel, "GetStatus").mockResolvedValue({
        state: "connected",
        profileId: "p-old",
        profileName: "Germany",
        serverAddr: "rtc-de.example.com:56000",
        mode: "vpn",
        vkAuthMode: "teams",
        activeWorkers: 18,
        bytesUp: 0,
        bytesDown: 0,
        upBps: 0,
        downBps: 0,
        connectedSince: 1000,
        pendingReconnect: true,
      }),
      vi.spyOn(api.auth, "GetVKAuthState").mockResolvedValue({
        loggedIn: false,
        lastLoginAt: 0,
        accountId: 0,
        accountName: "",
        captchaPending: false,
        captchaMode: "",
        accountJoinPending: false,
        accountJoinLink: "",
      }),
      vi.spyOn(api.tunnel, "GetLogs").mockResolvedValue([]),
      vi.spyOn(api.profiles, "ConsumePendingDeepLink").mockResolvedValue(""),
      vi.spyOn(api.settings, "ConsumeRecoveryWarning").mockResolvedValue(""),
      vi.spyOn(api.profiles, "ListProfiles").mockResolvedValue([]),
      vi.spyOn(api.profiles, "ListGroups").mockResolvedValue([]),
      vi.spyOn(api.profiles, "ListSubscriptions").mockResolvedValue([]),
      vi.spyOn(api.servers, "ListServers").mockResolvedValue([]),
    ];
    const reconnectSpy = vi.spyOn(api.tunnel, "Reconnect").mockResolvedValue();

    try {
      render(<App />);

      const reconnectBtn = await screen.findByRole("button", { name: /Reconnect Now/i });
      expect(
        screen.getByText(/Your active connection keeps running undisturbed/i),
      ).toBeInTheDocument();

      fireEvent.click(reconnectBtn);
      await waitFor(() => {
        expect(reconnectSpy).toHaveBeenCalledTimes(1);
      });
    } finally {
      spies.forEach((s) => s.mockRestore());
      reconnectSpy.mockRestore();
    }
  });

  it("ConnectPage displays verified VK account name, supports Check Session, and generates VK call hash", async () => {
    const verifySpy = vi.spyOn(api.auth, "VerifyVKSession").mockResolvedValue({
      loggedIn: true,
      lastLoginAt: 1700000000,
      accountId: 424242,
      accountName: "Anastasia Rybakova",
      captchaPending: false,
      captchaMode: "",
      accountJoinPending: false,
      accountJoinLink: "",
    });
    const genHashSpy = vi
      .spyOn(api.auth, "GenerateVKCallHash")
      .mockResolvedValue("FreshGeneratedHash987654");
    const toasts: string[] = [];

    try {
      render(
        <ConnectPage
          lang="en"
          settings={{
            theme: "dark",
            language: "en",
            minimizeToTray: true,
            startMinimized: false,
            autoStart: false,
            autoConnect: false,
            verboseLogs: false,
            logsAutoScroll: true,
            activeProfileId: "p-acc",
            activeGroupId: "default",
            mode: "vpn",
            noDtls: false,
            obfsMode: "audio",
            turnTransport: "tcp",
            turnHosts: "",
            turnPort: "",
            vkAuthMode: "account",
            vkAnonPath: "vkcalls",
            captchaMode: "auto",
            workers: 18,
            accountPerHash: 8,
            goDns: "yandex",
            dnsFallback: ["77.88.8.8", "1.1.1.1"],
            customDns: "",
            blockOutsideDns: false,
            socksAddr: "127.0.0.1:1080",
            socksAuth: false,
            socksUser: "",
            socksPass: "",
            setSystemProxy: false,
            diagAuto: true,
            defaultDirectPort: 56002,
            defaultRawPort: 56003,
            connectTimeoutEnabled: true,
            autoRecoverDeadTunnel: true,
            bypassMode: "all",
            bypassRules: "",
            whitelistRules: "",
            bypassRuGeoIp: false,
            subAutoUpdateIntervalHours: 3,
            subAutoUpdateOnStartup: true,
            updateCheckEnabled: false,
            updateRepo: "AnarogTheDragon/BetterPWDTT",
            lastUpdateCheckAt: 0,
          }}
          profiles={[
            {
              id: "p-acc",
              name: "Finland",
              groupId: "default",
              subscriptionId: "",
              serverAddr: "rtc-fi1.example.com:56000",
              directPort: 0,
              rawPort: 0,
              password: "secret",
              hashes: [],
              workers: 9,
              diagKey: "",
              modeOverride: "",
              obfsOverride: "",
              noDtlsOverride: "",
              adminPort: 0,
              adminPin: "",
              sortOrder: 0,
              createdAt: 1,
              updatedAt: 1,
              lastLatencyMs: 0,
            },
          ]}
          tunnel={{
            state: "disconnected",
            profileId: "",
            profileName: "",
            serverAddr: "",
            mode: "vpn",
            vkAuthMode: "account",
            activeWorkers: 0,
            bytesUp: 0,
            bytesDown: 0,
            upBps: 0,
            downBps: 0,
            connectedSince: 0,
            pendingReconnect: false,
          }}
          vkAuth={{
            loggedIn: true,
            lastLoginAt: 1700000000,
            accountId: 424242,
            accountName: "Anastasia Rybakova",
            captchaPending: false,
            captchaMode: "",
            accountJoinPending: false,
            accountJoinLink: "",
          }}
          onUpdateSettings={vi.fn(async () => {})}
          onOpenImport={vi.fn()}
          onToast={(m) => toasts.push(m)}
        />,
      );

      expect(screen.getByText(/VK account connected: Anastasia Rybakova/i)).toBeInTheDocument();

      fireEvent.click(screen.getByRole("button", { name: /Check Session/i }));
      await waitFor(() => {
        expect(verifySpy).toHaveBeenCalledTimes(1);
      });
      expect(toasts.some((m) => m.includes("Anastasia Rybakova"))).toBe(true);

      // Open Edit Hashes modal and click Generate VK Call Link
      fireEvent.click(screen.getAllByRole("button", { name: /VK Hashes/i })[0]);
      const genBtn = await screen.findByRole("button", { name: /Generate VK Call Link/i });
      fireEvent.click(genBtn);
      await waitFor(() => {
        expect(genHashSpy).toHaveBeenCalledTimes(1);
      });
      const textarea = screen.getByLabelText(/VK Hashes/i) as HTMLTextAreaElement;
      await waitFor(() => {
        expect(textarea.value).toContain("FreshGeneratedHash987654");
      });
    } finally {
      verifySpy.mockRestore();
      genHashSpy.mockRestore();
    }
  });

  it("ProfilesPage opens step-by-step ServerCheckModal for a single server while Ping All stays silent in background", async () => {
    const startDiagSpy = vi.spyOn(api.diagnostics, "StartDiagnostics").mockResolvedValue();
    const stopDiagSpy = vi.spyOn(api.diagnostics, "StopDiagnostics").mockResolvedValue();
    const pingAllSpy = vi.spyOn(api.diagnostics, "PingAllProfiles").mockResolvedValue([
      { profileId: "p-fi", name: "Finland", latencyMs: 158, error: "" },
      { profileId: "p-nl", name: "Netherlands", latencyMs: -1, error: "Server is not responding" },
    ]);
    const statusSpy = vi.spyOn(api.profiles, "FetchProfileStatuses").mockResolvedValue({});
    const onRefresh = vi.fn(async () => {});

    const sampleProfiles = [
      {
        id: "p-fi",
        name: "Finland",
        groupId: "default",
        subscriptionId: "",
        serverAddr: "153.51.191.48:56000",
        directPort: 56002,
        rawPort: 56003,
        password: "secret",
        hashes: [],
        workers: 16,
        diagKey: "somekey",
        modeOverride: "",
        obfsOverride: "",
        noDtlsOverride: "",
        adminPort: 56002,
        adminPin: "",
        sortOrder: 0,
        createdAt: 1,
        updatedAt: 1,
        lastLatencyMs: 0,
      },
      {
        id: "p-nl",
        name: "Netherlands",
        groupId: "default",
        subscriptionId: "",
        serverAddr: "153.51.180.170:56000",
        directPort: 56002,
        rawPort: 56003,
        password: "secret",
        hashes: [],
        workers: 16,
        diagKey: "somekey",
        modeOverride: "",
        obfsOverride: "",
        noDtlsOverride: "",
        adminPort: 56002,
        adminPin: "",
        sortOrder: 1,
        createdAt: 1,
        updatedAt: 1,
        lastLatencyMs: 0,
      },
    ];

    try {
      render(
        <ProfilesPage
          lang="en"
          settings={{
            theme: "dark",
            language: "en",
            minimizeToTray: true,
            startMinimized: false,
            autoStart: false,
            autoConnect: false,
            verboseLogs: false,
            logsAutoScroll: true,
            activeProfileId: "p-fi",
            activeGroupId: "default",
            mode: "vpn",
            noDtls: false,
            obfsMode: "audio",
            turnTransport: "tcp",
            turnHosts: "",
            turnPort: "",
            vkAuthMode: "teams",
            vkAnonPath: "vkcalls",
            captchaMode: "auto",
            workers: 18,
            accountPerHash: 8,
            goDns: "yandex",
            dnsFallback: ["77.88.8.8", "1.1.1.1"],
            customDns: "",
            blockOutsideDns: false,
            socksAddr: "127.0.0.1:1080",
            socksAuth: false,
            socksUser: "",
            socksPass: "",
            setSystemProxy: false,
            diagAuto: true,
            defaultDirectPort: 56002,
            defaultRawPort: 56003,
            connectTimeoutEnabled: true,
            autoRecoverDeadTunnel: true,
            bypassMode: "all",
            bypassRules: "",
            whitelistRules: "",
            bypassRuGeoIp: false,
            subAutoUpdateIntervalHours: 3,
            subAutoUpdateOnStartup: true,
            updateCheckEnabled: false,
            updateRepo: "AnarogTheDragon/BetterPWDTT",
            lastUpdateCheckAt: 0,
          }}
          profiles={sampleProfiles}
          groups={[
            {
              id: "default",
              name: "Default",
              subscriptionId: "",
              subscriptionUrl: "",
              collapsed: false,
              sortOrder: 0,
            },
          ]}
          subscriptions={[]}
          tunnel={{
            state: "disconnected",
            profileId: "",
            profileName: "",
            serverAddr: "",
            mode: "vpn",
            vkAuthMode: "teams",
            activeWorkers: 0,
            bytesUp: 0,
            bytesDown: 0,
            upBps: 0,
            downBps: 0,
            connectedSince: 0,
            pendingReconnect: false,
          }}
          onRefresh={onRefresh}
          onToast={vi.fn()}
          importOpen={false}
          setImportOpen={vi.fn()}
          initialImportText=""
        />,
      );

      // 1. Background Ping All must NOT open ServerCheckModal and must display latency & Error badges.
      fireEvent.click(screen.getByRole("button", { name: /Ping All/i }));
      await waitFor(() => {
        expect(pingAllSpy).toHaveBeenCalledTimes(1);
      });
      expect(startDiagSpy).not.toHaveBeenCalled();
      expect(await screen.findByText("158 ms")).toBeInTheDocument();
      expect(screen.getByText(/^error$/i)).toBeInTheDocument();
      expect(screen.getByText("Server is not responding")).toBeInTheDocument();

      // 2. Single-server Check button opens the interactive step-by-step ServerCheckModal.
      fireEvent.click(
        screen.getByRole("button", {
          name: /step-by-step connection check.*\(Finland\)/i,
        }),
      );
      await waitFor(() => {
        expect(startDiagSpy).toHaveBeenCalledWith("p-fi");
      });
      expect(await screen.findByText(/Checking connection/i)).toBeInTheDocument();
    } finally {
      startDiagSpy.mockRestore();
      stopDiagSpy.mockRestore();
      pingAllSpy.mockRestore();
      statusSpy.mockRestore();
    }
  });
});
