import {
  Activity, AppWindow, Bot, Bug, FileSearch, FileText, Gauge, History, LayoutDashboard, LockKeyhole, Settings, ShieldAlert, ShieldCheck, type LucideIcon,
} from "lucide-react";
import type { BootstrapInfo, UiMode } from "./types";

export type PageId =
  | "command" | "network" | "threats" | "applications" | "files" | "vulnerabilities" | "privacy"
  | "health" | "timeline" | "assistant" | "protection" | "reports" | "settings";

export interface PageContext {
  alertId?: string;
  focusAlertId?: string;
  question?: string;
  nonce?: number;
}

export interface PageProps {
  mode: UiMode;
  bootstrap: BootstrapInfo;
  onNavigate: (page: PageId, context?: PageContext) => void;
  context: PageContext;
}

export interface NavItem {
  id: PageId;
  label: string;
  short: string;
  icon: LucideIcon;
}

export const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "Monitor",
    items: [
      { id: "command", label: "Command Center", short: "Overview of your current security posture.", icon: LayoutDashboard },
      { id: "network", label: "Live Network", short: "Active connections and the applications behind them.", icon: Activity },
      { id: "threats", label: "Threat Detection", short: "Explained alerts and correlated activity chains.", icon: ShieldAlert },
      { id: "applications", label: "Applications", short: "Installed and running software, signatures and startup entries.", icon: AppWindow },
      { id: "files", label: "File Integrity", short: "Protected folders, baselines and file changes.", icon: FileSearch },
      { id: "vulnerabilities", label: "Vulnerabilities", short: "Known weaknesses matched to installed versions.", icon: Bug },
      { id: "privacy", label: "Privacy", short: "Camera and microphone last-use records.", icon: LockKeyhole },
    ],
  },
  {
    title: "Understand",
    items: [
      { id: "health", label: "Security Health", short: "Transparent scores with their reasons and limits.", icon: Gauge },
      { id: "timeline", label: "Security Timeline", short: "Security activity in chronological order.", icon: History },
      { id: "assistant", label: "Security Assistant", short: "Ask questions about your actual local findings.", icon: Bot },
    ],
  },
  {
    title: "Act",
    items: [
      { id: "protection", label: "Protection Center", short: "Approval-based actions, rollback and audit history.", icon: ShieldCheck },
      { id: "reports", label: "Reports", short: "Local PDF, CSV and JSON reports from real records.", icon: FileText },
      { id: "settings", label: "Settings", short: "Monitoring, privacy, platform capabilities and self-protection.", icon: Settings },
    ],
  },
];

export function metaFor(page: PageId): NavItem {
  for (const group of NAV_GROUPS) {
    const found = group.items.find((i) => i.id === page);
    if (found) return found;
  }
  return NAV_GROUPS[0].items[0];
}
