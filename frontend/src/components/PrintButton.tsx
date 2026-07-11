"use client";

/** ponytail: the browser is the PDF exporter. A reportlab/weasyprint pipeline buys nothing here. */
export function PrintButton() {
  return (
    <button
      onClick={() => window.print()}
      className="rounded-md border border-hairline bg-raised px-3 py-2 text-[12px] uppercase tracking-wider text-muted transition-colors hover:border-accent hover:text-text print:hidden"
    >
      Export PDF
    </button>
  );
}
