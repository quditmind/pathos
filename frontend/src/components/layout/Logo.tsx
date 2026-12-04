// Governed Code mark: a navy shield with a gold civic portico (pediment,
// architrave and base) framing a code glyph. The brand colours are fixed so
// the mark looks the same in light and dark themes.
const NAVY = "#14305E";
const GOLD = "#C9A227";
const SHIELD = "M16 2 4 6.5v8.2c0 7.3 5.1 13.6 12 15.3 6.9-1.7 12-8 12-15.3V6.5L16 2Z";

export function LogoMark({ className = "size-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <path d={SHIELD} fill={NAVY} />
      <path d={SHIELD} transform="translate(16 16) scale(.86) translate(-16 -16)" fill="none" stroke={GOLD} strokeWidth="1" />
      <path d="M9 12.6 16 8.6l7 4Z" fill={GOLD} />
      <rect x="9" y="13.4" width="14" height="1.3" fill={GOLD} />
      <path
        d="M12.6 16.4 10.4 18.7l2.2 2.3M19.4 16.4l2.2 2.3-2.2 2.3M17.1 16l-2.2 5.4"
        fill="none"
        stroke="#fff"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <rect x="9" y="22.5" width="14" height="1.3" fill={GOLD} />
    </svg>
  );
}

/**
 * Brand wordmark: "Quditmind | Governed Code". Vendor in the muted tone, product in
 * the existing Governed Code lettering; `mark={false}` renders the text only.
 */
export function Wordmark({ mark = true, size = "md" }: { mark?: boolean; size?: "md" | "lg" }) {
  const lg = size === "lg";
  return (
    <span className="flex items-center gap-2">
      {mark && <LogoMark className={lg ? "size-12" : "size-7"} />}
      <span className={lg ? "flex items-baseline gap-2 text-xl" : "flex items-baseline gap-1.5 text-[13px]"}>
        <span className="font-medium text-muted-foreground">Quditmind</span>
        <span className="text-border" aria-hidden>
          |
        </span>
        <span className={lg ? "font-semibold tracking-[0.14em]" : "text-[14px] font-semibold tracking-[0.12em]"}>Governed Code</span>
      </span>
    </span>
  );
}
