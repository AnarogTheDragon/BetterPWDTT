import { Events } from "@wailsio/runtime";
import {
  AuthService,
  DiagnosticsService,
  ProfilesService,
  ServersService,
  SettingsService,
  TunnelService,
} from "../../bindings/betterpwdtt/backend/index.js";

export type {
  AdminPasswordRecord,
  AppInfo,
  BypassBuildResult,
  DNSProbeResult,
  DeployProgressEvent,
  GeoIPRUInfo,
  ImportResult,
  LogEntry,
  ManagedServer,
  PingResult,
  Profile,
  ProfileGroup,
  ProfileSelfStatus,
  ServerPreflightResult,
  ServerSSHStatus,
  Settings,
  ShareLinksResult,
  Subscription,
  TunnelStatus,
  UpdateCheckResult,
  VKAuthState,
} from "../../bindings/betterpwdtt/backend/models.js";

export type { DiagEvent, HashCheckResult } from "../../bindings/betterpwdtt/core/models.js";

export const api = {
  settings: SettingsService,
  profiles: ProfilesService,
  servers: ServersService,
  diagnostics: DiagnosticsService,
  auth: AuthService,
  tunnel: TunnelService,
};

export function onEvent<T = unknown>(eventName: string, handler: (data: T) => void): () => void {
  try {
    return Events.On(eventName, (ev: { data?: T }) => {
      handler((ev?.data ?? ev) as T);
    });
  } catch {
    return () => {};
  }
}
