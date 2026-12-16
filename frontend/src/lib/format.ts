export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 Б";
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatSpeed(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 КБ/с";
  return `${formatBytes(bps)}/с`;
}

export function formatDuration(sinceUnixSec: number, nowSec: number): string {
  if (!sinceUnixSec || sinceUnixSec <= 0) return "00:00:00";
  const diff = Math.max(0, Math.floor(nowSec - sinceUnixSec));
  const h = Math.floor(diff / 3600);
  const m = Math.floor((diff % 3600) / 60);
  const s = diff % 60;
  return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
}

export function formatTimestamp(unixSec: number): string {
  if (!unixSec || unixSec <= 0) return "—";
  try {
    return new Date(unixSec * 1000).toLocaleString();
  } catch {
    return "—";
  }
}

export function detectFlagCode(name: string): string {
  const s = (name || "").toLowerCase();
  const map: Array<[string, string[]]> = [
    ["de", ["germany", "frankfurt", "berlin", "munich", "германия", "франкфурт", "берлин"]],
    ["nl", ["netherlands", "amsterdam", "нидерланды", "амстердам", "голландия"]],
    ["fi", ["finland", "helsinki", "финляндия", "хельсинки"]],
    ["se", ["sweden", "stockholm", "швеция", "стокгольм"]],
    ["gb", ["uk", "london", "britain", "великобритания", "лондон", "англия"]],
    ["us", ["usa", "united states", "new york", "miami", "los angeles", "dallas", "сша", "нью-йорк"]],
    ["fr", ["france", "paris", "франция", "париж"]],
    ["pl", ["poland", "warsaw", "польша", "варшава"]],
    ["lv", ["latvia", "riga", "латвия", "рига"]],
    ["lt", ["lithuania", "vilnius", "литва", "вильнюс"]],
    ["ee", ["estonia", "tallinn", "эстония", "таллин"]],
    ["cz", ["czech", "prague", "чехия", "прага"]],
    ["at", ["austria", "vienna", "австрия", "вена"]],
    ["ch", ["switzerland", "zurich", "швейцария", "цюрих"]],
    ["tr", ["turkey", "istanbul", "турция", "стамбул"]],
    ["kz", ["kazakhstan", "almaty", "astana", "казахстан", "алматы"]],
    ["ru", ["russia", "moscow", "spb", "россия", "москва", "петербург"]],
    ["jp", ["japan", "tokyo", "япония", "токио"]],
    ["sg", ["singapore", "сингапур"]],
    ["hk", ["hong kong", "гонконг"]],
    ["ca", ["canada", "toronto", "канада", "торонто"]],
    ["au", ["australia", "sydney", "австралия", "сидней"]],
  ];
  for (const [code, keys] of map) {
    if (keys.some((k) => s.includes(k))) return code;
  }
  const tokenMatch = s.match(/\b(at|au|ca|ch|cz|de|ee|fi|fr|gb|hk|jp|kz|lt|lv|nl|pl|ru|se|sg|tr|us)\b/i);
  if (tokenMatch) return tokenMatch[1].toLowerCase();
  return "";
}
