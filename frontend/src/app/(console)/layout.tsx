import { Masthead } from "@/components/shell/Masthead";
import { MobileNav } from "@/components/shell/MobileNav";
import { Sidebar } from "@/components/shell/Sidebar";
import { API_BASE, type Health } from "@/lib/api";

async function health(): Promise<Health | null> {
  try {
    const res = await fetch(`${API_BASE}/api/health`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as Health) : null;
  } catch {
    return null;
  }
}

/**
 * Console frame: a fixed masthead (search and engine state), a fixed sidebar, and the page.
 *
 * Health is read on the server so the data-source and engine pills are true in the first paint
 * rather than flickering from "checking" to an answer. Below the large breakpoint the sidebar
 * becomes a horizontal strip: five destinations fit, and a menu that hides five things hides
 * the product.
 */
export default async function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const h = await health();
  const synthetic = (h?.data ?? "").includes("sample");
  return (
    <div data-shell="console" className="min-h-full">
      <Masthead health={h} />
      <Sidebar synthetic={synthetic} />
      <MobileNav />
      {/* `overflow-x-clip`: the page never scrolls sideways; wide tables scroll inside themselves. */}
      <div className="min-w-0 overflow-x-clip pt-[calc(var(--topbar)+45px)] lg:pt-[var(--topbar)] lg:pl-[var(--shell)]">{children}</div>
    </div>
  );
}
