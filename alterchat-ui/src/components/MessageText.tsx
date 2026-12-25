import { Fragment } from "react";
import { AlterNetCard } from "./AlterNetCard";
import type { Lang } from "../i18n";

// Finds candidates only. A candidate becomes a card after the backend has
// checked the address, see AlterNetCard. Petname hosts never match.
const CANDIDATE = /alter:\/\/[a-z2-7]{56}(?![A-Za-z0-9])(?:\/[^\s<>"]*)?/g;

/** Links beyond this count in one message stay plain text. */
const MAX_CARDS = 5;

/**
 * Drops sentence punctuation, but keeps a ")" that closes one in the link.
 * `TRAILING_PUNCTUATION` in alternet_link.rs has to list the same characters.
 */
function trimPunctuation(link: string): string {
  let end = link.length;
  while (end > 0) {
    const c = link[end - 1];
    if (!".,;:!?)]}'…»”’".includes(c)) break;
    if (c === ")") {
      const kept = link.slice(0, end);
      if (kept.split("(").length >= kept.split(")").length) break;
    }
    end--;
  }
  return link.slice(0, end);
}

/** Splits text so that odd entries are link candidates. */
export function splitAlterNetLinks(text: string): string[] {
  const parts: string[] = [];
  let last = 0;
  for (const m of text.matchAll(CANDIDATE)) {
    // "xalter://" is another scheme. No lookbehind: older WebKit lacks it.
    if (m.index > 0 && /[A-Za-z0-9+.-]/.test(text[m.index - 1])) continue;
    const link = trimPunctuation(m[0]);
    parts.push(text.slice(last, m.index), link);
    last = m.index + link.length;
    if (parts.length >= MAX_CARDS * 2) break;
  }
  parts.push(text.slice(last));
  return parts;
}

interface Props {
  text: string;
  /** The sender is the user or an unblocked friend with a valid signature. */
  trustedSender: boolean;
  lang: Lang;
}

/** Message body: plain text, with AlterNet links shown as cards. */
export function MessageText({ text, trustedSender, lang }: Props) {
  if (!text.includes("alter://")) return <>{text}</>;
  return (
    <>
      {splitAlterNetLinks(text).map((part, i) => i % 2 === 1
        ? <AlterNetCard key={`${i}:${part}`} raw={part} trustedSender={trustedSender} lang={lang} />
        : <Fragment key={i}>{part}</Fragment>)}
    </>
  );
}
