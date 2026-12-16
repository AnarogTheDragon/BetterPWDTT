import React, { useEffect, useId, useRef } from "react";
import { IconX } from "@tabler/icons-react";

interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  wide?: boolean;
  closeLabel?: string;
  children: React.ReactNode;
}

/**
 * Native <dialog> wrapper using showModal(), top-layer backdrop, Esc dismissal,
 * and click-outside dismiss fallback (per Modern Web Guidance).
 */
export function ModalDialog({
  open,
  onClose,
  title,
  wide = false,
  closeLabel = "Закрыть",
  children,
}: ModalDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.returnValue = "";
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    const handleClose = () => {
      dlg.returnValue = "";
      onClose();
    };
    dlg.addEventListener("close", handleClose);

    // Light-dismiss fallback using press+release bounds (avoids text-selection accidental closes)
    let pressedOutside = false;
    const isOutside = (e: PointerEvent) => {
      const r = dlg.getBoundingClientRect();
      return (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      );
    };
    const onDown = (e: PointerEvent) => {
      pressedOutside = dlg.open && isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && dlg.open && isOutside(e)) {
        dlg.close();
      }
      pressedOutside = false;
    };
    dlg.addEventListener("pointerdown", onDown);
    dlg.addEventListener("pointerup", onUp);

    return () => {
      dlg.removeEventListener("close", handleClose);
      dlg.removeEventListener("pointerdown", onDown);
      dlg.removeEventListener("pointerup", onUp);
    };
  }, [onClose]);

  return (
    <dialog
      ref={ref}
      className={`modal-dialog${wide ? " wide" : ""}`}
      aria-labelledby={titleId}
      closedby="any"
    >
      <div className="modal-header">
        <h1 id={titleId}>{title}</h1>
        <button
          type="button"
          className="btn btn-icon"
          aria-label={closeLabel}
          onClick={() => ref.current?.close()}
        >
          <IconX size={17} />
        </button>
      </div>
      <div className="modal-body">{open ? children : null}</div>
    </dialog>
  );
}
