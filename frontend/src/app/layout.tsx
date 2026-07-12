import type { Metadata } from "next";
import Link from "next/link";
import { Fraunces, Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { CommandK } from "@/components/CommandK";
import { CopilotDock } from "@/components/CopilotDock";
import { NavBar } from "@/components/NavBar";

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



export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} ${fraunces.variable} h-full antialiased`}>
      <body className="grain flex min-h-full flex-col">
        <NavBar />
        <main className="flex-1 pt-[64px]">{children}</main>
        <CommandK />
        <CopilotDock />
      </body>
    </html>
  );
}
