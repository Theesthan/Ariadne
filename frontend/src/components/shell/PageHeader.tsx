/**
 * A page's title row: the title, one line of scope beside it, and the page's own actions on the
 * right. Not sticky: the masthead already holds the reader's place.
 */
export function PageHeader({
  title,
  scope,
  children,
}: {
  title: string;
  scope?: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-end gap-x-4 gap-y-2 px-5 pb-4 pt-6 lg:px-7">
      <h1 className="text-[26px] leading-[1.1] font-bold tracking-[-0.02em] text-paper">{title}</h1>
      {scope ? <p className="pb-[3px] text-[13px] text-paper-3">{scope}</p> : null}
      {children ? <div className="ml-auto flex items-center gap-2">{children}</div> : null}
    </header>
  );
}
