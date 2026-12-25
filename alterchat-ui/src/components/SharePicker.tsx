import { useEffect } from "react";
import { strings, type Lang } from "../i18n";
import type { Friend, SavedGroup } from "../types";

interface Props {
  text: string;
  friends: Friend[];
  groups: SavedGroup[];
  onPick: (target: { type: "group" | "friend"; id: string }) => void;
  onClose: () => void;
  lang: Lang;
}

/**
 * Text shared by another application (`alterchat://share`). The user picks a
 * conversation and the text is placed in its composer; it is never sent here.
 */
export function SharePicker({ text, friends, groups, onPick, onClose, lang }: Props) {
  const t = strings(lang);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <div className="modal-overlay">
      <div className="modal-content" role="dialog" aria-modal="true" aria-label={t.shareTitle}>
        <h3>{t.shareTitle}</h3>
        <div className="share-text">{text}</div>
        <div className="settings-note">{t.shareNote}</div>
        <div className="share-targets">
          {groups.map(g => (
            <button type="button" key={`g:${g.channel_name}`} className="cyber-btn" onClick={() => onPick({ type: "group", id: g.channel_name })}>
              ⬡ {g.channel_name}
            </button>
          ))}
          {friends.filter(f => !f.blocked).map(f => (
            <button type="button" key={`f:${f.peer_id}`} className="cyber-btn" title={f.peer_id} onClick={() => onPick({ type: "friend", id: f.peer_id })}>
              ● {f.nickname}
            </button>
          ))}
          {groups.length === 0 && friends.every(f => f.blocked) && <div className="settings-note">{t.shareNoTargets}</div>}
        </div>
        <div className="modal-actions">
          <button type="button" className="cyber-btn" onClick={onClose}>{t.cancel}</button>
        </div>
      </div>
    </div>
  );
}
