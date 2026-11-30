"use client";

import { Check, Copy } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";

interface CopyButtonProps {
  value: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
  iconOnly?: boolean;
  title?: string;
}

export default function CopyButton({
  value,
  label = "Copy",
  copiedLabel = "Copied",
  className,
  iconOnly = false,
  title,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      const area = document.createElement("textarea");
      area.value = value;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    setCopied(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1800);
  }

  return (
    <button
      aria-label={title ?? label}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border border-[#e5e5e7] bg-white px-2.5 py-1.5 text-xs text-[#6b7280] transition hover:border-[#18181b] hover:text-[#18181b] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#18181b]/15",
        copied && "border-[#a7f3d0] bg-[#ecfdf5] text-[#047857]",
        iconOnly && "px-1.5 py-1",
        className,
      )}
      onClick={copy}
      title={title ?? label}
      type="button"
    >
      <span aria-hidden="true" className="relative grid size-3.5 place-items-center">
        <Copy className={cn("absolute size-3.5 transition-all", copied && "scale-75 opacity-0")} />
        <Check className={cn("absolute size-3.5 transition-all", !copied && "scale-75 opacity-0")} />
      </span>
      {!iconOnly && <span>{copied ? copiedLabel : label}</span>}
    </button>
  );
}
