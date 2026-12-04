import { useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import type { Resolver } from "../report/fileUrl";
import { EyeGlyph, FileGlyph, FolderGlyph } from "./icons";
import { TextViewer } from "./TextViewer";

export function Check({ on, mixed = false }: { on: boolean; mixed?: boolean }) {
  return <span className={"check" + (on || mixed ? " check--on" : "")} />;
}

/** A link to a file if the server is expected to serve it, otherwise just its name. */
export function FileChip({
  name,
  path,
  resolve,
  dir = false,
  title,
}: {
  name: string;
  path: string;
  resolve: Resolver;
  dir?: boolean;
  title?: string;
}) {
  const isUrl = /^[a-z][a-z0-9+.-]*:\/\//i.test(path);
  // a $file_url is a link already; a path needs the server
  const href = isUrl ? (/^https?:/i.test(path) ? path : null) : resolve(path);
  const inner = (
    <>
      {dir ? <FolderGlyph /> : <FileGlyph />}
      <span>{name}</span>
    </>
  );
  const [viewing, setViewing] = useState(false);
  if (href && dir) {
    // a directory: no download or text view, just open the server's listing
    return (
      <a
        className="filechip"
        href={href}
        target="_blank"
        rel="noreferrer"
        title={title ?? `Open ${path}`}
      >
        {inner}
      </a>
    );
  }
  if (href) {
    return (
      <span className="filechip-group">
        <a
          className="filechip"
          href={href}
          target="_blank"
          rel="noreferrer"
          // browsers only honour `download` for same-origin URLs; others just open
          download=""
          title={title ?? `Download ${path}`}
        >
          {inner}
        </a>
        <button
          type="button"
          className="filechip-view"
          title={`View ${name} as text`}
          aria-label={`View ${name} as text`}
          onClick={(e) => {
            e.stopPropagation();
            setViewing(true);
          }}
        >
          <EyeGlyph />
        </button>
        {viewing && (
          <TextViewer
            url={href}
            name={name}
            onClose={() => setViewing(false)}
          />
        )}
      </span>
    );
  }
  const tip = title ?? path;
  return (
    <span className="filechip" title={tip}>
      {inner}
    </span>
  );
}

export function Pill({
  children,
  style,
  ...rest
}: {
  children: ReactNode;
  style?: CSSProperties;
} & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" className="pill" style={style} {...rest}>
      {children}
    </button>
  );
}
