import { Boot } from "@/components/Boot";
import { ConsoleFX } from "@/components/ConsoleFX";

export default function ConsoleLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="mx-auto w-full max-w-7xl px-6 py-10">
      <Boot />
      <ConsoleFX />
      {children}
    </div>
  );
}
