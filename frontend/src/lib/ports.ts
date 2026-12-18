import type { Profile, Settings } from "./api";

export const DEFAULT_DTLS_PORT = 56000;
export const DEFAULT_DIRECT_PORT = 56002;
export const DEFAULT_RAW_PORT = 56003;

export type TargetListener = "dtls" | "direct" | "raw";
export type PortSource = "profile" | "settings" | "default";

export interface ResolvedEndpoint {
  host: string;
  targetAddr: string;
  dtlsAddr: string;
  dtlsPort: number;
  directPort: number;
  rawPort: number;
  activePort: number;
  listener: TargetListener;
  source: PortSource;
}

export function isValidPortOrZero(v: number): boolean {
  return Number.isInteger(v) && v >= 0 && v <= 65535;
}

export function isValidPort(v: number): boolean {
  return Number.isInteger(v) && v >= 1 && v <= 65535;
}

export function splitHostAndPort(
  addr: string,
  fallbackPort = DEFAULT_DTLS_PORT,
): { host: string; port: number } {
  const trimmed = (addr || "").trim();
  if (!trimmed) {
    return { host: "", port: fallbackPort };
  }
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close > 0) {
      const host = trimmed.slice(1, close).trim();
      if (trimmed.length > close + 1 && trimmed[close + 1] === ":") {
        const parsed = Number.parseInt(trimmed.slice(close + 2), 10);
        return {
          host,
          port: isValidPort(parsed) ? parsed : fallbackPort,
        };
      }
      return { host, port: fallbackPort };
    }
  }
  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0 && firstColon === lastColon) {
    const host = trimmed.slice(0, lastColon).trim();
    const portStr = trimmed.slice(lastColon + 1).trim();
    const parsed = /^\d+$/.test(portStr) ? Number.parseInt(portStr, 10) : NaN;
    return {
      host,
      port: isValidPort(parsed) ? parsed : fallbackPort,
    };
  }
  return { host: trimmed, port: fallbackPort };
}

export function formatHostPort(host: string, port: number): string {
  const cleanHost = (host || "").trim().replace(/^\[|\]$/g, "");
  if (!cleanHost) return "";
  const safePort = isValidPort(port) ? port : DEFAULT_DTLS_PORT;
  return cleanHost.includes(":") ? `[${cleanHost}]:${safePort}` : `${cleanHost}:${safePort}`;
}

export function resolveEffectiveEndpoint(
  profile: Profile | null | undefined,
  settings: Settings,
  effectiveMode: string,
  effectiveNoDtls: boolean,
): ResolvedEndpoint {
  const { host, port: dtlsPort } = splitHostAndPort(
    profile?.serverAddr ?? "",
    DEFAULT_DTLS_PORT,
  );
  const dtlsAddr = host ? formatHostPort(host, dtlsPort) : profile?.serverAddr ?? "";

  let directPort = DEFAULT_DIRECT_PORT;
  let directSource: PortSource = "default";
  if (profile && isValidPort(profile.directPort)) {
    directPort = profile.directPort;
    directSource = "profile";
  } else if (isValidPort(settings.defaultDirectPort)) {
    directPort = settings.defaultDirectPort;
    directSource = "settings";
  }

  let rawPort = DEFAULT_RAW_PORT;
  let rawSource: PortSource = "default";
  if (profile && isValidPort(profile.rawPort)) {
    rawPort = profile.rawPort;
    rawSource = "profile";
  } else if (isValidPort(settings.defaultRawPort)) {
    rawPort = settings.defaultRawPort;
    rawSource = "settings";
  }

  if (effectiveMode === "rawtun") {
    return {
      host,
      targetAddr: host ? formatHostPort(host, rawPort) : dtlsAddr,
      dtlsAddr,
      dtlsPort,
      directPort,
      rawPort,
      activePort: rawPort,
      listener: "raw",
      source: rawSource,
    };
  }

  if (effectiveNoDtls) {
    return {
      host,
      targetAddr: host ? formatHostPort(host, directPort) : dtlsAddr,
      dtlsAddr,
      dtlsPort,
      directPort,
      rawPort,
      activePort: directPort,
      listener: "direct",
      source: directSource,
    };
  }

  return {
    host,
    targetAddr: dtlsAddr,
    dtlsAddr,
    dtlsPort,
    directPort,
    rawPort,
    activePort: dtlsPort,
    listener: "dtls",
    source: "profile",
  };
}
