import type { CSSProperties, ReactNode } from "react";
import type { Resolver } from "../report/fileUrl";
import { FileGlyph, FolderGlyph } from "./icons";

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
  const tip = title ?? (href ? `Open ${path}` : path);
  return href ? (
    <a
      className="filechip"
      href={href}
      target="_blank"
      rel="noreferrer"
      title={tip}
    >
      {inner}
    </a>
  ) : (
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
