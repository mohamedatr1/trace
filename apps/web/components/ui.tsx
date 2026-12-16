"use client";

import type { ReactNode } from "react";

/* Shared small building blocks, matched to the workstation palette. */

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 py-10" role="status" aria-label={label || "Loading"}>
      <span className="trace-pulse inline-block h-2.5 w-2.5 rounded-full bg-[#1E9BF0]" />
      <span className="text-sm text-[#9A978E]">{label || "Loading…"}</span>
      <span className="trace-shimmer ml-2 hidden h-3 flex-1 max-w-xs bg-[#1A1A1A] sm:block" />
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="mb-4 flex items-start justify-between gap-3 border border-[#5A3226] bg-[#241512] px-3 py-2.5 text-sm text-[#E8B4A0]"
    >
      <span className="min-w-0 break-words">{message}</span>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="shrink-0 border border-[#7A4633] px-2 py-0.5 text-xs text-[#EDEDE8] hover:bg-[#2E1B14]"
        >
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function EmptyState({
  title,
  hint,
  action,
}: {
  title: string;
  hint?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 border border-dashed border-[#2A2A2A] bg-[#101010] px-6 py-12 text-center">
      <p className="text-sm font-medium text-[#EDEDE8]">{title}</p>
      {hint ? <p className="max-w-md text-xs leading-relaxed text-[#9A978E]">{hint}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 className="text-lg font-semibold tracking-tight text-[#EDEDE8]">{title}</h2>
        {description ? <p className="mt-0.5 max-w-2xl text-xs text-[#9A978E]">{description}</p> : null}
      </div>
      {children ? <div className="flex flex-wrap items-center gap-2">{children}</div> : null}
    </div>
  );
}

export const inputCls =
  "h-9 w-full border border-[#2A2A2A] bg-[#101010] px-3 text-sm text-[#EDEDE8] placeholder:text-[#5E5B54] focus:border-[#1E9BF0] focus:outline-none";
export const selectCls =
  "h-9 border border-[#2A2A2A] bg-[#101010] px-2 text-sm text-[#EDEDE8] focus:border-[#1E9BF0] focus:outline-none";
export const btnPrimary =
  "inline-flex h-9 items-center justify-center gap-2 bg-[#1E9BF0] px-4 text-sm font-medium text-white hover:bg-[#2D9CDB] disabled:cursor-not-allowed disabled:opacity-40";
export const btnGhost =
  "inline-flex h-9 items-center justify-center gap-2 border border-[#2A2A2A] bg-[#141414] px-3 text-sm text-[#EDEDE8] hover:border-[#3A3A3A] hover:bg-[#1A1A1A] disabled:cursor-not-allowed disabled:opacity-40";
export const btnSmall =
  "inline-flex h-7 items-center justify-center gap-1.5 border border-[#2A2A2A] bg-[#141414] px-2.5 text-xs text-[#EDEDE8] hover:border-[#3D3D3D] hover:bg-[#1C1C1C] disabled:cursor-not-allowed disabled:opacity-40 aria-pressed:border-[#1E9BF0] aria-pressed:text-[#5BB8F5]";

export function Field({
  label,
  htmlFor,
  children,
  hint,
}: {
  label: string;
  htmlFor?: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <label htmlFor={htmlFor} className="block">
      <span className="micro-label mb-1.5 block">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11px] text-[#6E6B63]">{hint}</span> : null}
    </label>
  );
}

export function Chip({
  children,
  tone = "neutral",
  title,
}: {
  children: ReactNode;
  tone?: "neutral" | "blue" | "olive" | "red" | "green";
  title?: string;
}) {
  const tones: Record<string, string> = {
    neutral: "border-[#2E2E2E] text-[#B8B5AC] bg-[#161616]",
    blue: "border-[#1E3E57] text-[#7FC4F5] bg-[#0E1D29]",
    olive: "border-[#4A4224] text-[#D8C77E] bg-[#1D1A0E]",
    red: "border-[#5A2E2A] text-[#E5A49D] bg-[#211211]",
    green: "border-[#274435] text-[#96C9AE] bg-[#0F1D16]",
  };
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 border px-1.5 py-0.5 text-[10px] font-medium tracking-wide ${tones[tone]}`}
    >
      {children}
    </span>
  );
}

export function StatusDot({ ok, label }: { ok: boolean | null; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] text-[#9A978E]">
      <span
        aria-hidden
        className={`inline-block h-2 w-2 rounded-full ${
          ok === null ? "bg-[#55534C]" : ok ? "bg-[#5BAE7A]" : "bg-[#CD5C5C]"
        }`}
      />
      {label}
    </span>
  );
}

export function SkeletonRows({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2" aria-hidden>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="trace-shimmer h-9 bg-[#161616]" style={{ opacity: 1 - i * 0.12 }} />
      ))}
    </div>
  );
}

export function NoWorkspace({ onGoOverview }: { onGoOverview: () => void }) {
  return (
    <EmptyState
      title="No workspace selected"
      hint="Create or pick a workspace first — everything in TRACE is scoped to one workspace."
      action={
        <button type="button" onClick={onGoOverview} className={btnPrimary}>
          Go to Overview
        </button>
      }
    />
  );
}
