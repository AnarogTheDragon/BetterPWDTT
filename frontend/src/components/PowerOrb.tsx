import powerIcon from "../assets/power-icon.png";
import shapeDark from "../assets/shape-dark.png";
import shapeLight from "../assets/shape-light.png";

interface PowerOrbProps {
  state: string;
  disabled?: boolean;
  theme: string;
  label: string;
  onToggle: () => void;
}

export function PowerOrb({ state, disabled, theme, label, onToggle }: PowerOrbProps) {
  const isLight =
    theme === "light" ||
    (theme === "system" &&
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-color-scheme: light)").matches);

  const isPressed = state === "connected" || state === "connecting";

  return (
    <button
      type="button"
      className="orb-button"
      data-state={state}
      aria-pressed={isPressed}
      aria-label={label}
      disabled={disabled}
      onClick={onToggle}
    >
      <img
        src={isLight ? shapeLight : shapeDark}
        alt=""
        className="orb-bg"
      />
      <img src={powerIcon} alt="" className="orb-icon" />
    </button>
  );
}
