import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Cross } from "./icons";

/** Stop reading after this many bytes so a huge output can't hang the tab. */
const MAX_BYTES = 2 * 1024 * 1024;

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | {
      kind: "ok";
      text: string;
      bytes: number;
      truncated: boolean;
      binary: boolean;
    };

async function readCapped(
  resp: Response,
  limit: number
): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  if (!resp.body) {
    const all = new Uint8Array(await resp.arrayBuffer());
    return { bytes: all.slice(0, limit), truncated: all.length > limit };
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
    if (total > limit) {
      truncated = true;
      await reader.cancel();
      break;
    }
  }
  const out = new Uint8Array(Math.min(total, limit));
  let off = 0;
  for (const c of chunks) {
    const n = Math.min(c.length, out.length - off);
    out.set(c.subarray(0, n), off);
    off += n;
    if (off >= out.length) break;
  }
  return { bytes: out, truncated };
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** A modal that fetches `url` and shows its contents as plain text. */
export function TextViewer({
  url,
  name,
  onClose,
}: {
  url: string;
  name: string;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
  }, []);

  useEffect(() => {
    const ctl = new AbortController();
    setState({ kind: "loading" });
    (async () => {
      try {
        const resp = await fetch(url, {
          cache: "no-cache",
          signal: ctl.signal,
        });
        if (!resp.ok)
          throw new Error(`${resp.status} ${resp.statusText || "error"}`);
        const { bytes, truncated } = await readCapped(resp, MAX_BYTES);
        // NUL bytes near the start almost always mean a binary file
        const binary = bytes.subarray(0, 8000).includes(0);
        const text = binary
          ? ""
          : new TextDecoder("utf-8", { fatal: false }).decode(bytes);
        setState({ kind: "ok", text, bytes: bytes.length, truncated, binary });
      } catch (e) {
        if (ctl.signal.aborted) return;
        const msg = e instanceof Error ? e.message : String(e);
        setState({
          kind: "error",
          message:
            e instanceof TypeError
              ? `Couldn't fetch the file (${msg}). If it's on another host, that server must allow CORS.`
              : msg,
        });
      }
    })();
    return () => ctl.abort();
  }, [url]);

  return createPortal(
    <dialog
      ref={ref}
      className="viewer"
      aria-label={`Contents of ${name}`}
      onClose={onClose}
      // React events bubble through portals; keep clicks out of the row/canvas underneath
      onClick={(e) => {
        e.stopPropagation();
        if (e.target === ref.current) ref.current.close(); // backdrop click
      }}
      onMouseDown={(e) => e.stopPropagation()}
      onPointerDown={(e) => e.stopPropagation()}
    >
      <div className="viewer__head">
        <span className="viewer__name" title={url}>
          {name}
        </span>
        {state.kind === "ok" && (
          <span className="viewer__meta">
            {formatBytes(state.bytes)}
            {state.truncated && " (truncated)"}
          </span>
        )}
        <a
          className="viewer__btn"
          href={url}
          target="_blank"
          rel="noreferrer"
          download=""
        >
          Download
        </a>
        <button
          type="button"
          className="viewer__close"
          aria-label="Close"
          onClick={() => ref.current?.close()}
        >
          <Cross size={12} />
        </button>
      </div>
      <div className="viewer__body">
        {state.kind === "loading" && <p className="viewer__note">Loading…</p>}
        {state.kind === "error" && (
          <p className="viewer__note viewer__note--error">{state.message}</p>
        )}
        {state.kind === "ok" &&
          (state.binary ? (
            <p className="viewer__note">
              This looks like a binary file. Use Download to save it.
            </p>
          ) : (
            <>
              {state.truncated && (
                <p className="viewer__note">
                  Showing the first {formatBytes(MAX_BYTES)}. Download the file
                  to see all of it.
                </p>
              )}
              <pre className="viewer__text">{state.text}</pre>
            </>
          ))}
      </div>
    </dialog>,
    document.body
  );
}
