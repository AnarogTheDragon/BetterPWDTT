import { cloneElement, isValidElement, ReactElement, useEffect, useId, useState } from "react";

interface ActionTipProps {
  tip: string;
  align?: "start" | "center" | "end";
  placement?: "bottom" | "top";
  children: ReactElement<Record<string, unknown>>;
}

/**
 * Accessible hover + keyboard-focus tooltip for action buttons.
 * Follows WCAG 1.4.13 (dismissible with Escape, hoverable, persistent while focused/hovered)
 * and keeps the trigger button's accessible name untouched by wiring aria-describedby.
 */
export function ActionTip({
  tip,
  align = "center",
  placement = "bottom",
  children,
}: ActionTipProps) {
  const tipId = useId();
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  if (!tip.trim()) {
    return children;
  }

  let trigger = children;
  if (isValidElement(children)) {
    const existingDescribedBy =
      typeof children.props["aria-describedby"] === "string"
        ? children.props["aria-describedby"]
        : "";
    const mergedDescribedBy = existingDescribedBy
      ? `${existingDescribedBy} ${tipId}`
      : tipId;
    const origFocus = children.props.onFocus as ((e: unknown) => void) | undefined;
    const origBlur = children.props.onBlur as ((e: unknown) => void) | undefined;
    trigger = cloneElement(children, {
      "aria-describedby": mergedDescribedBy,
      onFocus: (e: unknown) => {
        setOpen(true);
        origFocus?.(e);
      },
      onBlur: (e: unknown) => {
        setOpen(false);
        origBlur?.(e);
      },
    });
  }

  return (
    <span
      className="action-tip-wrap"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      {trigger}
      <span
        id={tipId}
        role="tooltip"
        aria-hidden={!open}
        className={`action-tip-bubble align-${align} place-${placement} ${open ? "is-open" : ""}`}
      >
        {tip}
      </span>
    </span>
  );
}
