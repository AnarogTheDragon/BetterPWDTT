import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { IconCheck, IconCopy } from "@tabler/icons-react";
import { ModalDialog } from "./ModalDialog";
import { ShareLinksResult } from "../lib/api";

interface QrPreviewModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  links: ShareLinksResult | null;
}

export function QrPreviewModal({ open, onClose, title, links }: QrPreviewModalProps) {
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [copiedKey, setCopiedKey] = useState("");

  useEffect(() => {
    let active = true;
    if (!open || !links?.qwdttUri) {
      setQrDataUrl("");
      return;
    }
    QRCode.toDataURL(links.qwdttUri, {
      width: 240,
      margin: 2,
      color: { dark: "#000000", light: "#ffffff" },
    })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {
        if (active) setQrDataUrl("");
      });
    return () => {
      active = false;
    };
  }, [open, links]);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(""), 1600);
    } catch {
      // clipboard unavailable in test env
    }
  };

  return (
    <ModalDialog open={open} onClose={onClose} title={title}>
      {links ? (
        <div className="form-stack">
          {qrDataUrl && (
            <div style={{ display: "grid", placeItems: "center", paddingBlock: 6 }}>
              <img
                src={qrDataUrl}
                alt="QR-код конфигурации qwdtt://"
                width={216}
                height={216}
                style={{ borderRadius: 12, background: "#fff", padding: 6 }}
              />
            </div>
          )}

          <div className="field">
            <label htmlFor="share-qwdtt">Ссылка qwdtt://</label>
            <div className="input-with-toggle">
              <input
                id="share-qwdtt"
                className="input mono"
                readOnly
                value={links.qwdttUri}
              />
              <button
                type="button"
                className="btn"
                onClick={() => copyText("qwdtt", links.qwdttUri)}
              >
                {copiedKey === "qwdtt" ? <IconCheck size={16} /> : <IconCopy size={16} />}
                Копировать
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="share-wdtt">Совместимая ссылка wdtt://</label>
            <div className="input-with-toggle">
              <input
                id="share-wdtt"
                className="input mono"
                readOnly
                value={links.wdttUri}
              />
              <button
                type="button"
                className="btn"
                onClick={() => copyText("wdtt", links.wdttUri)}
              >
                {copiedKey === "wdtt" ? <IconCheck size={16} /> : <IconCopy size={16} />}
                Копировать
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="share-json">Конфигурация JSON (.conf)</label>
            <textarea
              id="share-json"
              className="textarea"
              readOnly
              value={links.confJson}
            />
            <div className="row-actions">
              <button
                type="button"
                className="btn"
                onClick={() => copyText("json", links.confJson)}
              >
                {copiedKey === "json" ? <IconCheck size={16} /> : <IconCopy size={16} />}
                Копировать JSON
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </ModalDialog>
  );
}
