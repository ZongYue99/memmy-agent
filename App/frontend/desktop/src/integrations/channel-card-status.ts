// Copied from MemMate main 20074bb6, im-connections-page.tsx.
import type { ChannelConnection, ChannelDefinition } from "@memmy/local-api-contracts";
type ChannelCardStatus = "connected" | "connecting" | "expired" | "error" | "disconnected" | "unsupported";

export function channelCardStatus(
  definition: Pick<ChannelDefinition, "enabled">,
  connection: ChannelConnection | undefined
): ChannelCardStatus {
  if (!definition.enabled) return "unsupported";
  if (!connection || connection.status === "pendingQr" || connection.status === "disabled") return "disconnected";
  if (connection.status === "connected") return "connected";
  if (connection.status === "starting" || connection.status === "restarting") return "connecting";
  if (connection.status === "expired") return "expired";
  if (connection.status === "unsupported") return "unsupported";
  return "error";
}
