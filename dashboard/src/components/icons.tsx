import type { CSSProperties } from "react";

interface P {
  size?: number;
  style?: CSSProperties;
}
const base = (size: number, viewBox: string) =>
  ({
    width: size,
    height: size,
    viewBox,
    fill: "none",
    "aria-hidden": true,
  } as const);

export const Logo = ({ size = 20 }: P) => (
  <svg {...base(size, "0 0 20 20")} stroke="#1C1C1A" strokeWidth="1.6">
    <circle cx="4" cy="10" r="2.5" />
    <circle cx="16" cy="4" r="2.5" />
    <circle cx="16" cy="16" r="2.5" />
    <path d="M6.3 9 13.7 5M6.3 11l7.4 4" />
  </svg>
);
export const Tick = ({ size = 10 }: P) => (
  <svg {...base(size, "0 0 10 10")} stroke="#fff" strokeWidth="1.8">
    <path d="M2 5.2 4.2 7.3 8 3" />
  </svg>
);
export const Dash = ({ size = 10 }: P) => (
  <svg {...base(size, "0 0 10 10")} stroke="#fff" strokeWidth="1.8">
    <path d="M2.5 5h5" />
  </svg>
);
export const Cross = ({
  size = 10,
  stroke = "currentColor",
}: P & { stroke?: string }) => (
  <svg {...base(size, "0 0 10 10")} stroke={stroke} strokeWidth="1.6">
    <path d="M2 2l6 6M8 2 2 8" />
  </svg>
);
export const Chevron = ({ size = 12, rotate = 0 }: P & { rotate?: number }) => (
  <svg
    {...base(size, "0 0 12 12")}
    stroke="#66655F"
    strokeWidth="1.6"
    className="chevron"
    style={{ transform: `rotate(${rotate}deg)` }}
  >
    <path d="M4 2.5 7.5 6 4 9.5" />
  </svg>
);
export const GraphGlyph = ({ size = 12 }: P) => (
  <svg {...base(size, "0 0 12 12")} stroke="currentColor" strokeWidth="1.3">
    <circle cx="2.5" cy="6" r="1.6" />
    <circle cx="9.5" cy="2.5" r="1.6" />
    <circle cx="9.5" cy="9.5" r="1.6" />
    <path d="M4 5.3 8 3.2M4 6.7l4 2.1" />
  </svg>
);
export const ColumnsGlyph = ({ size = 14 }: P) => (
  <svg {...base(size, "0 0 14 14")} stroke="#1C1C1A" strokeWidth="1.4">
    <rect x="1.5" y="2" width="11" height="10" rx="1.5" />
    <path d="M5.2 2v10M8.8 2v10" />
  </svg>
);
export const FileGlyph = ({ size = 12 }: P) => (
  <svg
    {...base(size, "0 0 12 12")}
    stroke="#66655F"
    strokeWidth="1.3"
    style={{ flex: "none" }}
  >
    <path d="M3 1h4l2.5 2.5V11H3z" />
    <path d="M7 1v2.5h2.5" />
  </svg>
);
export const EyeGlyph = ({ size = 12 }: P) => (
  <svg
    {...base(size, "0 0 12 12")}
    stroke="currentColor"
    strokeWidth="1.3"
    style={{ flex: "none" }}
  >
    <path d="M0.8 6C2.2 3.4 4 2.2 6 2.2S9.8 3.4 11.2 6C9.8 8.6 8 9.8 6 9.8S2.2 8.6 0.8 6z" />
    <circle cx="6" cy="6" r="1.7" />
  </svg>
);
export const FolderGlyph = ({ size = 12 }: P) => (
  <svg
    {...base(size, "0 0 12 12")}
    stroke="#66655F"
    strokeWidth="1.3"
    style={{ flex: "none" }}
  >
    <path d="M1 3h3.5l1 1.2H11V10H1z" />
  </svg>
);
export const GearGlyph = ({ size = 12 }: P) => (
  <svg
    {...base(size, "0 0 12 12")}
    stroke="#fff"
    strokeWidth="1.4"
    style={{ flex: "none" }}
  >
    <circle cx="6" cy="6" r="2" />
    <path d="M6 0.8v1.6M6 9.6v1.6M0.8 6h1.6M9.6 6h1.6M2.3 2.3l1.1 1.1M8.6 8.6l1.1 1.1M2.3 9.7l1.1-1.1M8.6 3.4l1.1-1.1" />
  </svg>
);
export const Minus = ({ size = 14 }: P) => (
  <svg {...base(size, "0 0 14 14")} stroke="#1C1C1A" strokeWidth="1.6">
    <path d="M3 7h8" />
  </svg>
);
export const Plus = ({ size = 14 }: P) => (
  <svg {...base(size, "0 0 14 14")} stroke="#1C1C1A" strokeWidth="1.6">
    <path d="M3 7h8M7 3v8" />
  </svg>
);
