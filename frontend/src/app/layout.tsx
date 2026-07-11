import type { Metadata } from "next";
import Link from "next/link";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { HealthBadge } from "@/components/HealthBadge";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "Ariadne — supply-chain risk",
  description: "Follow the thread from a buried CVE to every exposed application.",
};

const NAV = [
  { href: "/", label: "Portfolio" },
  { href: "/contagion", label: "Contagion" },
  { href: "/remediation", label: "Remediation" },
  { href: "/copilot", label: "Copilot" },
  { href: "/report", label: "Report" },
];

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}>
      <body className="flex min-h-full flex-col">
        <header className="sticky top-0 z-20 border-b border-hairline bg-canvas/85 backdrop-blur">
          <div className="mx-auto flex w-full max-w-7xl items-center gap-8 px-6 py-3">
            <Link href="/" className="flex items-baseline gap-2">
              <span className="text-[15px] font-semibold tracking-[0.24em]">ARIADNE</span>
              <span className="hidden text-[11px] text-muted sm:inline">supply-chain risk</span>
            </Link>
            <nav className="flex items-center gap-5 text-[13px] text-muted">
              {NAV.map((n) => (
                <Link key={n.href} href={n.href} className="transition-colors hover:text-text">
                  {n.label}
                </Link>
              ))}
            </nav>
            <div className="ml-auto">
              <HealthBadge />
            </div>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-6 py-8">{children}</main>
      </body>
    </html>
  );
}
