import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Input } from "@/components/ui/input";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { useId, useState } from "react";
import { cn } from "@/lib/utils";

/**
 * Dangerous-action confirmation. Two intensities:
 *  - "danger" (default) — copper + espresso, calm but unambiguous
 *  - "critical"        — oxide red, used only for SEV-1 / irrecoverable
 */
export function ConfirmDangerDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmText = "Confirm",
  onConfirm,
  requirePhrase,
  severity = "danger",
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  title: string;
  description: string;
  confirmText?: string;
  onConfirm: () => void;
  requirePhrase?: string;
  severity?: "danger" | "critical";
}) {
  const [typed, setTyped] = useState("");
  const phraseInputId = useId();
  const ready = !requirePhrase || typed === requirePhrase;
  const critical = severity === "critical";

  return (
    <AlertDialog
      open={open}
      onOpenChange={(v) => {
        onOpenChange(v);
        if (!v) setTyped("");
      }}
    >
      <AlertDialogContent className="overflow-hidden p-0">
        {/* Severity accent strip */}
        <div
          className="h-1 w-full"
          style={{
            background: critical
              ? "linear-gradient(90deg, var(--destructive), #7A2018)"
              : "linear-gradient(90deg, var(--copper-500), var(--espresso-700))",
          }}
        />
        <div className="px-6 pt-5 pb-2">
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2 text-[color:var(--espresso-900)]">
              <span
                className={cn(
                  "flex h-7 w-7 items-center justify-center rounded-md",
                  critical
                    ? "bg-destructive/12 text-destructive"
                    : "bg-[color:var(--copper-600)]/14 text-[color:var(--copper-600)]",
                )}
              >
                {critical ? (
                  <ShieldAlert className="h-4 w-4" />
                ) : (
                  <AlertTriangle className="h-4 w-4" />
                )}
              </span>
              {title}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-[color:var(--olive-700)]">
              {description}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {requirePhrase ? (
            <div className="mt-4 space-y-1.5">
              <label htmlFor={phraseInputId} className="text-xs text-[color:var(--olive-700)]">
                Type{" "}
                <span className="font-mono text-[color:var(--espresso-900)]">{requirePhrase}</span>{" "}
                to confirm
              </label>
              <Input
                id={phraseInputId}
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
                className="font-mono"
                spellCheck={false}
                autoComplete="off"
              />
            </div>
          ) : null}
        </div>
        <AlertDialogFooter
          className="border-t px-6 py-3"
          style={{ borderColor: "var(--border-warm)", background: "var(--paper-2)" }}
        >
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={!ready}
            onClick={onConfirm}
            className={cn(
              "font-semibold",
              critical
                ? "bg-destructive text-destructive-foreground hover:bg-destructive/90"
                : "copper-button",
            )}
          >
            {confirmText}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
