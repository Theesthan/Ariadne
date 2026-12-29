/** The five console sections, shared by the sidebar and the narrow-screen strip. */
export const NAV = [
  {
    href: "/dashboard",
    label: "Exposure",
    icon: <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />,
  },
  {
    href: "/contagion",
    label: "Blast radius",
    icon: (
      <>
        <circle cx="12" cy="12" r="3" />
        <circle cx="12" cy="12" r="8" />
      </>
    ),
  },
  {
    href: "/reachability",
    label: "Reachability",
    icon: (
      <>
        <circle cx="6" cy="6" r="2" />
        <circle cx="18" cy="18" r="2" />
        <path d="M6 8v4a4 4 0 0 0 4 4h6" />
      </>
    ),
  },
  { href: "/remediation", label: "Remediation", icon: <path d="M5 12l5 5L20 7" /> },
  {
    href: "/report",
    label: "Report",
    icon: <path d="M7 3h8l4 4v14H7zM15 3v4h4" />,
  },
] as const;

/** An application's page belongs to Exposure: it is opened from the Exposure table. */
export function activeSection(pathname: string): string | null {
  if (pathname.startsWith("/apps/")) return "/dashboard";
  return NAV.find((n) => pathname.startsWith(n.href))?.href ?? null;
}
