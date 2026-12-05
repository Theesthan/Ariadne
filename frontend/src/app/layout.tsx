import type { Metadata } from "next";
import { Archivo, Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

/*
  Two families and a mono, each with a job.

  Archivo for headings: an engineered grotesque with tight apertures that holds up at large sizes
  without looking like a marketing page. Inter for everything a person reads at length. JetBrains
  Mono only where characters must align in a column: versions, purls, advisory ids, file paths.
*/
const display = Archivo({
  variable: "--font-display-face",
  subsets: ["latin"],
  weight: ["500", "600", "700"],
  display: "swap",
});

const sans = Inter({
  variable: "--font-sans-face",
  subsets: ["latin"],
  display: "swap",
});

const mono = JetBrains_Mono({
  variable: "--font-mono-face",
  subsets: ["latin"],
  weight: ["400", "500"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "Ariadne",
  description:
    "Trace a vulnerability from the dependency nobody declared to every application that runs it.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${display.variable} ${sans.variable} ${mono.variable}`}>
      <body>{children}</body>
    </html>
  );
}
