import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, Copy, EyeOff, Lock, X } from 'lucide-react';

export interface RevealPayload {
  title: string;
  label: string;
  value: string;
  secondaryLabel?: string;
  secondaryValue?: string;
  address?: string;
  path?: string;
  walletId?: string;
}

export function RevealGateModal({
  payload,
  onClose,
}: {
  payload: RevealPayload | null;
  onClose: () => void;
}) {
  const [confirmText, setConfirmText] = useState('');
  const [unlocked, setUnlocked] = useState(false);
  const [copied, setCopied] = useState(false);
  const [fetching, setFetching] = useState(false);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [revealedValue, setRevealedValue] = useState('');
  const [revealedSecondary, setRevealedSecondary] = useState<string | undefined>(undefined);
  const [revealedPhrase, setRevealedPhrase] = useState<string | undefined>(undefined);

  useEffect(() => {
    setConfirmText('');
    setUnlocked(false);
    setCopied(false);
    setFetching(false);
    setFetchError(null);
    setRevealedValue(payload?.value || '');
    setRevealedSecondary(payload?.secondaryValue);
    setRevealedPhrase(undefined);
  }, [payload]);

  if (!payload) return null;

  const matchesReveal = confirmText.trim() === 'REVEAL';

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!matchesReveal) return;
    if (payload.value) {
      setUnlocked(true);
      return;
    }
    if (!payload.walletId) {
      setFetchError('No secret material or wallet identifier supplied.');
      return;
    }
    setFetching(true);
    setFetchError(null);
    try {
      const res = await fetch(`/api/wallets/${encodeURIComponent(payload.walletId)}/secret`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Parallax-Confirm': 'reveal-secret',
        },
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setFetchError(data.error || 'Failed to unlock secret from encrypted store.');
        return;
      }
      const primary = data.wifCompressed || data.stellarSecret || data.secret || data.phrase || '';
      setRevealedValue(primary);
      setRevealedSecondary(data.secret && data.secret !== primary ? data.secret : undefined);
      setRevealedPhrase(data.phrase);
      setUnlocked(true);
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : 'Unable to reach secret unlock endpoint.');
    } finally {
      setFetching(false);
    }
  };

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div
      id="reveal-gate-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="reveal-gate-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-lg rounded-2xl border border-amber-400/25 bg-[#101115] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex size-9 items-center justify-center rounded-lg border border-amber-400/30 bg-amber-400/10 text-amber-300">
              <AlertTriangle className="size-4" aria-hidden="true" />
            </div>
            <div>
              <h2 id="reveal-gate-title" className="font-display text-lg font-semibold text-white">
                {payload.title || 'Human-in-the-Loop Key Reveal'}
              </h2>
              <p className="text-xs text-white/50">Security gate — explicit confirmation required</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close key reveal modal"
            className="rounded-lg p-1.5 text-white/45 hover:bg-white/10 hover:text-white"
          >
            <X className="size-4" />
          </button>
        </div>

        <div className="mt-4 rounded-xl border border-rose-400/25 bg-rose-400/[0.06] p-3.5 text-xs leading-relaxed text-rose-200">
          You are about to expose a private key to the clipboard/screen. Anyone with access to this screen or clipboard
          history can spend funds controlled by this key.
        </div>

        {payload.address ? (
          <div className="mt-3 rounded-lg border border-white/[0.07] bg-black/40 p-2.5">
            <div className="eyebrow">Associated public address</div>
            <div className="mono mt-1 break-all text-[11px] text-white/75">{payload.address}</div>
            {payload.path ? <div className="mono mt-1 text-[10px] text-white/40">Path: {payload.path}</div> : null}
          </div>
        ) : null}

        {!unlocked ? (
          <form className="mt-4 space-y-3" onSubmit={handleUnlock}>
            <label className="block">
              <span className="text-xs font-medium text-white/80">
                Type <span className="mono font-semibold text-amber-300">REVEAL</span> to unlock sensitive material
              </span>
              <input
                type="text"
                autoFocus
                value={confirmText}
                onChange={(e) => setConfirmText(e.target.value)}
                placeholder="Type REVEAL"
                spellCheck={false}
                autoComplete="off"
                className="mono mt-2 h-10 w-full rounded-lg border border-white/15 bg-black/50 px-3 text-sm text-white placeholder:text-white/25 focus:border-amber-400/60 focus:outline-none"
              />
            </label>

            {fetchError ? (
              <div className="rounded-lg border border-rose-400/30 bg-rose-400/10 p-2.5 text-xs text-rose-200">
                {fetchError}
              </div>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-white/10 px-4 py-2 text-xs font-medium text-white/70 hover:bg-white/[0.05]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={!matchesReveal || fetching}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-400 px-4 py-2 text-xs font-semibold text-[#1b1200] transition-opacity disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Lock className="size-3.5" aria-hidden="true" />
                {fetching ? 'Unlocking…' : 'Unlock Key'}
              </button>
            </div>
          </form>
        ) : (
          <div className="mt-4 space-y-3">
            <div className="rounded-xl border border-[#53eabc]/30 bg-black/60 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold text-[#53eabc]">{payload.label}</span>
                <button
                  type="button"
                  onClick={() => handleCopy(revealedValue)}
                  className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10"
                >
                  {copied ? <Check className="size-3 text-[#53eabc]" /> : <Copy className="size-3" />}
                  {copied ? 'Copied' : 'Copy to Clipboard'}
                </button>
              </div>
              <pre className="mono mt-2 select-all break-all whitespace-pre-wrap text-xs leading-relaxed text-amber-200">
                {revealedValue}
              </pre>
            </div>

            {revealedSecondary ? (
              <div className="rounded-xl border border-white/10 bg-black/50 p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-white/65">{payload.secondaryLabel || 'Raw key'}</span>
                  <button
                    type="button"
                    onClick={() => handleCopy(revealedSecondary)}
                    className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/80 hover:bg-white/10"
                  >
                    <Copy className="size-3" />
                    Copy
                  </button>
                </div>
                <pre className="mono mt-2 select-all break-all whitespace-pre-wrap text-[11px] text-white/80">
                  {revealedSecondary}
                </pre>
              </div>
            ) : null}

            {revealedPhrase ? (
              <div className="rounded-xl border border-white/10 bg-black/50 p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-white/65">BIP-39 Recovery Phrase</span>
                  <button
                    type="button"
                    onClick={() => handleCopy(revealedPhrase)}
                    className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/80 hover:bg-white/10"
                  >
                    <Copy className="size-3" />
                    Copy
                  </button>
                </div>
                <pre className="mono mt-2 select-all break-all whitespace-pre-wrap text-[11px] text-white/80">
                  {revealedPhrase}
                </pre>
              </div>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="inline-flex items-center gap-1.5 rounded-lg bg-white/10 px-4 py-2 text-xs font-medium text-white hover:bg-white/15"
              >
                <EyeOff className="size-3.5" aria-hidden="true" />
                Hide & Close
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
