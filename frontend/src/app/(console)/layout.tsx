import { Sidebar } from "@/components/shell/Sidebar";

/**
 * Console frame. The sidebar is fixed and the content scrolls under a sticky bar, so a person
 * keeps their place in the estate while reading one application.
 *
 * Below the large breakpoint the sidebar collapses to a top strip rather than a hamburger: five
 * destinations fit, and a menu that hides five things is a menu that hides the product.
 */
export default function ConsoleLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-full">
      <Sidebar />
      {/* `overflow-x-clip` rather than `auto`: the page itself must never scroll sideways. Tables
          and the navigation strip do their own horizontal scrolling inside, which is where it
          belongs. Without this the strip's items widen the document and every panel inherits the
          inflated width. */}
      <div className="min-w-0 overflow-x-clip lg:pl-[var(--shell)]">{children}</div>
    </div>
  );
}
