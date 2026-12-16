import type { Lang } from "./i18n";

export type DnsProviderMode =
  | "operator"
  | "yandex"
  | "cloudflare"
  | "google"
  | "adguard"
  | "quad9"
  | "custom"
  | "doh-yandex"
  | "doh-cloudflare"
  | "doh-google"
  | "doh-adguard"
  | "doh-quad9"
  | "doh";

export interface DnsProviderOption {
  value: DnsProviderMode;
  group: "udp" | "doh";
  labelEn: string;
  labelRu: string;
  detailEn: string;
  detailRu: string;
}

export const DNS_PROVIDER_OPTIONS: DnsProviderOption[] = [
  {
    value: "operator",
    group: "udp",
    labelEn: "Operator / Network DNS",
    labelRu: "Операторский DNS",
    detailEn: "Uses network/fallback DNS first, Yandex DNS as backup · UDP :53",
    detailRu: "DNS сети основным, Яндекс DNS запасным · UDP :53",
  },
  {
    value: "yandex",
    group: "udp",
    labelEn: "Yandex DNS",
    labelRu: "Яндекс DNS",
    detailEn: "77.88.8.8 · 77.88.8.1 · UDP :53",
    detailRu: "77.88.8.8 · 77.88.8.1 · UDP :53",
  },
  {
    value: "cloudflare",
    group: "udp",
    labelEn: "Cloudflare",
    labelRu: "Cloudflare",
    detailEn: "1.1.1.1 · 1.0.0.1 · UDP :53",
    detailRu: "1.1.1.1 · 1.0.0.1 · UDP :53",
  },
  {
    value: "google",
    group: "udp",
    labelEn: "Google DNS",
    labelRu: "Google DNS",
    detailEn: "8.8.8.8 · 8.8.4.4 · UDP :53",
    detailRu: "8.8.8.8 · 8.8.4.4 · UDP :53",
  },
  {
    value: "adguard",
    group: "udp",
    labelEn: "AdGuard DNS",
    labelRu: "AdGuard DNS",
    detailEn: "94.140.14.14 · 94.140.15.15 · UDP :53",
    detailRu: "94.140.14.14 · 94.140.15.15 · UDP :53",
  },
  {
    value: "quad9",
    group: "udp",
    labelEn: "Quad9",
    labelRu: "Quad9",
    detailEn: "9.9.9.9 · 149.112.112.112 · UDP :53",
    detailRu: "9.9.9.9 · 149.112.112.112 · UDP :53",
  },
  {
    value: "custom",
    group: "udp",
    labelEn: "Custom DNS (IP / port)",
    labelRu: "Свой DNS (IP / порт)",
    detailEn: "Enter custom UDP IP or host:port servers below · UDP :53",
    detailRu: "Укажите свой IP или host:port ниже · UDP :53",
  },
  {
    value: "doh-yandex",
    group: "doh",
    labelEn: "Yandex DoH",
    labelRu: "Яндекс DoH",
    detailEn: "common.dot.dns.yandex.net · 77.88.8.8 · DoH HTTPS",
    detailRu: "common.dot.dns.yandex.net · 77.88.8.8 · DoH HTTPS",
  },
  {
    value: "doh-cloudflare",
    group: "doh",
    labelEn: "Cloudflare DoH",
    labelRu: "Cloudflare DoH",
    detailEn: "cloudflare-dns.com · 1.1.1.1 · DoH HTTPS",
    detailRu: "cloudflare-dns.com · 1.1.1.1 · DoH HTTPS",
  },
  {
    value: "doh-google",
    group: "doh",
    labelEn: "Google DoH",
    labelRu: "Google DoH",
    detailEn: "dns.google · 8.8.8.8 · DoH HTTPS",
    detailRu: "dns.google · 8.8.8.8 · DoH HTTPS",
  },
  {
    value: "doh-adguard",
    group: "doh",
    labelEn: "AdGuard DoH",
    labelRu: "AdGuard DoH",
    detailEn: "dns.adguard-dns.com · 94.140.14.14 · DoH HTTPS",
    detailRu: "dns.adguard-dns.com · 94.140.14.14 · DoH HTTPS",
  },
  {
    value: "doh-quad9",
    group: "doh",
    labelEn: "Quad9 DoH",
    labelRu: "Quad9 DoH",
    detailEn: "dns.quad9.net · 9.9.9.9 · DoH HTTPS",
    detailRu: "dns.quad9.net · 9.9.9.9 · DoH HTTPS",
  },
  {
    value: "doh",
    group: "doh",
    labelEn: "Custom DoH (HTTPS)",
    labelRu: "Свой DoH (HTTPS)",
    detailEn: "Enter custom https://.../dns-query endpoint(s) below · DoH HTTPS",
    detailRu: "Укажите https:// URL сервера DoH ниже · DoH HTTPS",
  },
];

const FIXED_MODES = new Set<DnsProviderMode>([
  "operator",
  "yandex",
  "cloudflare",
  "google",
  "adguard",
  "quad9",
  "doh-yandex",
  "doh-cloudflare",
  "doh-google",
  "doh-adguard",
  "doh-quad9",
]);

export const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

export function isValidHostPortStr(raw: string): boolean {
  const s = raw.trim();
  const idx = s.lastIndexOf(":");
  if (idx <= 0 || idx === s.length - 1) return false;
  const host = s.slice(0, idx).trim();
  const port = Number(s.slice(idx + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return false;
  return true;
}

function isValidHttpsUrl(raw: string): boolean {
  const s = raw.trim();
  if (!/^https:\/\//i.test(s)) return false;
  try {
    const u = new URL(s);
    return Boolean(u.hostname);
  } catch {
    return false;
  }
}

export function splitGoDnsValue(raw: string): {
  mode: DnsProviderMode;
  customValue: string;
} {
  const trimmed = (raw || "").trim();
  const low = trimmed.toLowerCase();
  if (!trimmed) {
    return { mode: "yandex", customValue: "" };
  }
  if (low === "system" || low === "operator") {
    return { mode: "operator", customValue: "" };
  }
  if (FIXED_MODES.has(low as DnsProviderMode)) {
    return { mode: low as DnsProviderMode, customValue: "" };
  }
  if (low.startsWith("custom:")) {
    return { mode: "custom", customValue: trimmed.slice(7).trim() };
  }
  if (low.startsWith("doh:")) {
    return { mode: "doh", customValue: trimmed.slice(4).trim() };
  }
  if (low.startsWith("https://")) {
    return { mode: "doh", customValue: trimmed };
  }
  return { mode: "custom", customValue: trimmed };
}

export function joinGoDnsValue(
  mode: DnsProviderMode,
  customValue: string,
): string {
  if (mode === "custom") {
    return `custom:${customValue.trim()}`;
  }
  if (mode === "doh") {
    return `doh:${customValue.trim()}`;
  }
  return mode;
}

export function getDnsProviderOption(
  mode: DnsProviderMode,
): DnsProviderOption {
  return (
    DNS_PROVIDER_OPTIONS.find((opt) => opt.value === mode) ??
    DNS_PROVIDER_OPTIONS[1]
  );
}

export function formatDnsProviderOption(
  opt: DnsProviderOption,
  lang: Lang,
): { label: string; detail: string } {
  return {
    label: lang === "ru" ? opt.labelRu : opt.labelEn,
    detail: lang === "ru" ? opt.detailRu : opt.detailEn,
  };
}

export function isValidGoDnsStr(raw: string): boolean {
  const s = raw.trim();
  if (!s) return false;
  const low = s.toLowerCase();
  if (low === "system" || FIXED_MODES.has(low as DnsProviderMode)) {
    return true;
  }
  if (low.startsWith("custom:")) {
    const rest = s.slice(7).trim();
    if (!rest) return false;
    const tokens = rest
      .split(/[,\s;]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    return tokens.length > 0 && tokens.every((t) => IPV4_RE.test(t) || isValidHostPortStr(t));
  }
  if (low.startsWith("doh:")) {
    const rest = s.slice(4).trim();
    if (!rest) return false;
    const tokens = rest
      .split(/[,\s]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    return tokens.length > 0 && tokens.every(isValidHttpsUrl);
  }
  if (low.startsWith("https://")) {
    return isValidHttpsUrl(s);
  }
  return IPV4_RE.test(s) || isValidHostPortStr(s);
}
