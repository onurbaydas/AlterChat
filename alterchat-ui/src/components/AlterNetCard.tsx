import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { strings, type Lang } from "../i18n";
import type { AlterNetLink } from "../types";

const ALTERNET_RELEASES = "https://github.com/onurbaydas/AlterNet/releases/latest";

interface Props {
  raw: string;
  trustedSender: boolean;
  lang: Lang;
}

/**
 * A validated `alter://` link. Shows only the address itself: nothing about
 * the site is looked up, and nothing happens until the user clicks.
 */
export function AlterNetCard({ raw, trustedSender, lang }: Props) {
  const t = strings(lang);
  // undefined while the backend checks the link, null when it is not valid.
  const [link, setLink] = useState<AlterNetLink | null | undefined>(undefined);
  const [state, setState] = useState<"idle" | "confirm" | "opened" | "missing">("idle");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    invoke<AlterNetLink>("parse_alternet_link", { uri: raw })
      .then(l => { if (active) setLink(l); })
      .catch(() => { if (active) setLink(null); });
    return () => { active = false; };
  }, [raw]);

  if (link === null) return <>{raw}</>;

  // Until checked, the card only reserves its space (so the scroll position
  // stays put) and has no working buttons.
  if (link === undefined) {
    return (
      <span className="alternet-card" aria-busy="true">
        <span className="alternet-card-title">{t.alterNetSite}</span>
        <span className="alternet-card-address">…</span>
        <span className="alternet-card-actions">
          <button type="button" className="cyber-btn" disabled>{t.alterNetOpen}</button>
        </span>
      </span>
    );
  }

  const open = async () => {
    setError("");
    try {
      await invoke("open_alternet_link", { uri: link.uri });
      setState("opened");
    } catch (err) {
      setState("missing");
      if (String(err) !== "no-handler") setError(String(err));
    }
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(link.uri);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError(t.copyFailed);
    }
  };

  return (
    <span className="alternet-card">
      <span className="alternet-card-title">
        {t.alterNetSite}
        {!trustedSender && <span className="alternet-card-warning">⚠ {t.alterNetUnknownSender}</span>}
      </span>
      <span className="alternet-card-address" title={link.uri}>
        {state === "confirm" ? link.uri : `alter://${link.host.slice(0, 10)}…${link.host.slice(-6)}`}
        {state !== "confirm" && <bdi className="alternet-card-path">{link.path}</bdi>}
      </span>
      {state === "confirm" ? (
        <>
          <span className="alternet-card-note" role="alert">{t.alterNetConfirm}</span>
          <span className="alternet-card-actions">
            <button type="button" className="cyber-btn" onClick={() => setState("idle")}>{t.cancel}</button>
            <button type="button" className="cyber-btn" onClick={open}>{t.alterNetOpenAnyway}</button>
          </span>
        </>
      ) : (
        <span className="alternet-card-actions">
          <button type="button" className="cyber-btn" onClick={() => trustedSender ? open() : setState("confirm")}>{t.alterNetOpen}</button>
          <button type="button" className="cyber-btn" onClick={copy}>{copied ? t.copied : t.copy}</button>
        </span>
      )}
      {(state === "opened" || state === "missing") && (
        <span className="alternet-card-note" role="status">
          {state === "missing" ? t.alterNetMissing : t.alterNetNotOpened}{" "}
          <a
            href={ALTERNET_RELEASES}
            onClick={(e) => {
              e.preventDefault();
              invoke("plugin:opener|open_url", { url: ALTERNET_RELEASES }).catch(console.error);
            }}
          >
            {t.alterNetDownload}
          </a>
        </span>
      )}
      {error && <span className="alternet-card-note alternet-card-error">{error}</span>}
    </span>
  );
}
