import type { ComponentProps } from "react";
import { cn } from "./cn";

/** ComponentProps includes `ref` (React 19), so callers can manage focus. */
type Props = ComponentProps<"button"> & { variant?: "default" | "ghost" };

export function Button({ className, variant = "default", type = "button", ...props }: Props) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex min-h-10 items-center justify-center rounded-md px-4 text-sm font-medium disabled:opacity-50",
        variant === "default" ? "bg-primary text-primary-foreground hover:opacity-90" : "border border-border hover:bg-muted",
        className,
      )}
      {...props}
    />
  );
}
