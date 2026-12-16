import { IconWorld } from "@tabler/icons-react";
import { detectFlagCode } from "../lib/format";

interface ServerFlagProps {
  name: string;
  size?: number;
}

export function ServerFlag({ name, size = 20 }: ServerFlagProps) {
  const code = detectFlagCode(name);
  if (!code) {
    return (
      <span
        style={{
          display: "inline-grid",
          placeItems: "center",
          inlineSize: size,
          blockSize: size,
          borderRadius: 4,
          background: "var(--surface-elevated)",
          color: "var(--text-muted)",
          flexShrink: 0,
        }}
        aria-hidden="true"
      >
        <IconWorld size={Math.max(13, size - 6)} />
      </span>
    );
  }
  return (
    <img
      src={`/flags/${code}.svg`}
      alt=""
      width={size}
      height={Math.round(size * 0.75)}
      style={{ borderRadius: 3, objectFit: "cover", flexShrink: 0 }}
    />
  );
}
