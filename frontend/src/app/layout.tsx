import type { Metadata } from "next";
import Link from "next/link";
import { Fraunces, Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { CommandK } from "@/components/CommandK";
import { CopilotDock } from "@/components/CopilotDock";
import { HealthBadge } from "@/components/HealthBadge";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });
const fraunces = Fraunces({
  variable: "--font-fraunces",
  subsets: ["latin"],
  style: ["normal", "italic"],
  axes: ["opsz"],
});

export const metadata: Metadata = {
  title: "Ariadne — supply-chain risk intelligence",
  description: "Follow the thread from a buried CVE to every exposed application.",
};

const NAV = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/contagion", label: "Contagion" },
  { href: "/remediation", label: "Remediation" },
  { href: "/report", label: "Report" },
];

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} ${fraunces.variable} h-full antialiased`}>
      <body className="grain flex min-h-full flex-col">
        <header className="sticky top-0 z-20 border-b border-hairline/70 bg-canvas/80 backdrop-blur-md">
          <div className="mx-auto flex w-full max-w-7xl items-center gap-10 px-6 py-4">
            <Link href="/" className="flex items-baseline gap-3">
              <span className="text-[17px] font-semibold tracking-[0.28em]">ARIADNE</span>
              <span className="hidden text-[12px] text-muted md:inline">supply-chain risk intelligence</span>
            </Link>
            <nav className="flex items-center gap-6 text-[14px] text-muted">
              {NAV.map((n) => (
                <Link key={n.href} href={n.href} className="transition-colors hover:text-text">
                  {n.label}
                </Link>
              ))}
            </nav>
            <div className="ml-auto flex items-center gap-5">
              <span className="num hidden rounded border border-hairline px-2 py-1 text-[11px] text-muted/80 lg:inline">
                ⌘K search
              </span>
              <span className="hidden sm:block">
                <HealthBadge />
              </span>
            </div>
          </div>
        </header>
        <main className="flex-1">{children}</main>
        <CommandK />
        <CopilotDock />
      </body>
    </html>
  );
}
