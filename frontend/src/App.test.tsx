import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { formatBytes, formatDuration, formatGiB, detectFlagCode } from "./lib/format";
import { ModalDialog } from "./components/ModalDialog";
import { ConnectPage } from "./pages/ConnectPage";
import { ProfilesPage } from "./pages/ProfilesPage";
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
          socksAddr: "127.0.0.1:1080",
          socksAuth: false,
          socksUser: "",
          socksPass: "",
          setSystemProxy: false,
          diagAuto: true,
          defaultDirectPort: 56003,
          defaultRawPort: 56004,
          bypassMode: "all",
          bypassRules: "",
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
      expect(screen.getByText(/Devices: 10 of 13/i)).toBeInTheDocument();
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
        socksAddr: "127.0.0.1:1080",
        socksAuth: false,
        socksUser: "",
        socksPass: "",
        setSystemProxy: false,
        diagAuto: true,
        defaultDirectPort: 56003,
        defaultRawPort: 56004,
        bypassMode: "all",
        bypassRules: "",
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

    // Change VK Auth back to VK Links & Tunnel Mode to SOCKS5 via Settings (zero Save button!) and verify Connect immediately reflects both
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    const vkAuthSelect = screen.getByLabelText(/VK Auth Mode/i) as HTMLSelectElement;
    fireEvent.change(vkAuthSelect, { target: { value: "anonymous" } });
    const modeSelect = screen.getByLabelText(/Default Tunnel Mode/i) as HTMLSelectElement;
    fireEvent.change(modeSelect, { target: { value: "socks" } });

    await waitFor(() => {
      expect(saveSpy).toHaveBeenCalled();
    });

    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(screen.getByRole("radio", { name: "VK Links" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "SOCKS5" })).toBeChecked();
    expect(screen.getByText(/Backup method: uses your own VK call links anonymously/i)).toBeInTheDocument();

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
          socksAddr: "127.0.0.1:1080",
          socksAuth: false,
          socksUser: "",
          socksPass: "",
          setSystemProxy: false,
          diagAuto: true,
          defaultDirectPort: 56003,
          defaultRawPort: 56004,
          bypassMode: "all",
          bypassRules: "",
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
});
