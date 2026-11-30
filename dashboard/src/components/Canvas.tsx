import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { PointerEvent, ReactNode } from "react";
import { Minus, Plus } from "./icons";

const LEVELS = [0.25, 0.33, 0.5, 0.67, 0.8, 1, 1.25, 1.5, 2];
const MIN = 0.2;
const MAX = 2;

interface Props {
  /** size of the content at 100% */
  width: number;
  height: number;
  zoom: number;
  onZoom: (z: number) => void;
  label: string;
  /** shown above the content, not scaled */
  overlay?: ReactNode;
  children: ReactNode;
}

/** A pannable (drag the background) and zoomable area for a diagram. */
export function Canvas({
  width,
  height,
  zoom,
  onZoom,
  label,
  overlay,
  children,
}: Props) {
  const el = useRef<HTMLDivElement>(null);
  const drag = useRef<{
    x: number;
    y: number;
    sl: number;
    st: number;
    id: number;
  } | null>(null);
  const keepCenter = useRef<{ cx: number; cy: number } | null>(null);
  const resetScroll = useRef(false);
  const [panning, setPanning] = useState(false);

  // after the content has been resized for the new zoom, put the same point back in the middle
  useLayoutEffect(() => {
    const e = el.current;
    if (!e) return;
    if (resetScroll.current) {
      resetScroll.current = false;
      e.scrollLeft = 0;
      e.scrollTop = 0;
    } else if (keepCenter.current) {
      e.scrollLeft = keepCenter.current.cx * zoom - e.clientWidth / 2;
      e.scrollTop = keepCenter.current.cy * zoom - e.clientHeight / 2;
    }
    keepCenter.current = null;
  }, [zoom]);

  const setZoom = useCallback(
    (nz: number) => {
      const e = el.current;
      if (e) {
        keepCenter.current = {
          cx: (e.scrollLeft + e.clientWidth / 2) / zoom,
          cy: (e.scrollTop + e.clientHeight / 2) / zoom,
        };
      }
      onZoom(nz);
    },
    [zoom, onZoom]
  );

  const fit = () => {
    const e = el.current;
    if (!e) return;
    const nz = Math.max(
      MIN,
      Math.floor(
        Math.min(
          (e.clientWidth - 16) / width,
          (e.clientHeight - 16) / height,
          1
        ) * 100
      ) / 100
    );
    resetScroll.current = true;
    onZoom(nz);
    if (nz === zoom) {
      e.scrollLeft = 0;
      e.scrollTop = 0;
    }
  };

  const down = (ev: PointerEvent<HTMLDivElement>) => {
    const e = el.current;
    if (!e || ev.button !== 0) return;
    if ((ev.target as Element).closest("button, input, a, label")) return;
    drag.current = {
      x: ev.clientX,
      y: ev.clientY,
      sl: e.scrollLeft,
      st: e.scrollTop,
      id: ev.pointerId,
    };
    e.setPointerCapture(ev.pointerId);
    ev.preventDefault();
    setPanning(true);
  };
  const move = (ev: PointerEvent<HTMLDivElement>) => {
    const d = drag.current;
    const e = el.current;
    if (!d || !e) return;
    e.scrollLeft = d.sl - (ev.clientX - d.x);
    e.scrollTop = d.st - (ev.clientY - d.y);
  };
  const up = () => {
    const d = drag.current;
    if (!d) return;
    try {
      el.current?.releasePointerCapture(d.id);
    } catch {
      /* already released */
    }
    drag.current = null;
    setPanning(false);
  };

  const smaller = LEVELS.filter((l) => l < zoom - 1e-6).pop() ?? MIN;
  const larger = LEVELS.find((l) => l > zoom + 1e-6) ?? MAX;

  return (
    <div className="canvas-wrap">
      <div
        ref={el}
        className={"canvas" + (panning ? " canvas--panning" : "")}
        aria-label={`${label}: drag the background to pan`}
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={up}
      >
        {overlay}
        <div
          className="stage"
          style={{
            width: Math.ceil(width * zoom),
            height: Math.ceil(height * zoom),
          }}
        >
          <div
            className="stage-inner"
            style={{ width, height, transform: `scale(${zoom})` }}
          >
            {children}
          </div>
        </div>
      </div>
      <div className="zoom" role="group" aria-label="Zoom">
        <button
          type="button"
          aria-label="Zoom out"
          title="Zoom out"
          disabled={zoom <= MIN + 1e-6}
          onClick={() => setZoom(smaller)}
        >
          <Minus />
        </button>
        <button
          type="button"
          aria-label="Reset zoom to 100%"
          title="Reset to 100%"
          style={{ minWidth: 52 }}
          onClick={() => setZoom(1)}
        >
          {Math.round(zoom * 100)}%
        </button>
        <button
          type="button"
          aria-label="Zoom in"
          title="Zoom in"
          disabled={zoom >= MAX - 1e-6}
          onClick={() => setZoom(larger)}
        >
          <Plus />
        </button>
        <span className="sep" aria-hidden="true" />
        <button
          type="button"
          aria-label="Zoom to fit everything"
          title="Fit everything in view"
          onClick={fit}
        >
          Fit
        </button>
      </div>
    </div>
  );
}
