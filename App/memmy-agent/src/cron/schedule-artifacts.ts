import path from "node:path";
import { deliverableArtifactKind, pathsFromScheduleTool, type EnterpriseScheduleRun } from "@memmy/local-api-contracts";

/** Collect summary text and deliverable file/image artifacts produced by one scheduled run turn. */
export function collectScheduleRunOutput(input: {
  cwd?: string;
  messages?: ReadonlyArray<Record<string, any>>;
  deliveredMedia?: ReadonlyArray<string>;
  deliveredContents?: ReadonlyArray<string>;
  response?: { content?: string | null; media?: ReadonlyArray<string> | null } | null;
}): { summary: string; artifacts: EnterpriseScheduleRun["artifacts"] } {
  const responseContent = input.response?.content ?? "";
  const summary = responseContent.trim()
    ? responseContent
    : (input.deliveredContents ?? []).map((s) => s.trim()).filter(Boolean).join("\n\n");

  const seen = new Set<string>();
  const artifacts: EnterpriseScheduleRun["artifacts"] = [];
  const add = (target: string) => {
    const absolute = resolveDeliverablePath(input.cwd, target);
    if (!absolute || seen.has(absolute)) return;
    const name = path.basename(absolute);
    const kind = deliverableArtifactKind(name);
    if (!name || !kind) return;
    seen.add(absolute);
    artifacts.push({ id: absolute, name, kind, url: absolute });
  };

  const callsById = new Map<string, { name: string; args: Record<string, unknown> }>();
  for (const msg of input.messages ?? []) {
    if (msg.role === "assistant" && Array.isArray(msg.tool_calls)) {
      for (const call of msg.tool_calls) {
        const name = call?.function?.name;
        if (call?.id && typeof name === "string") {
          callsById.set(call.id, { name, args: parseToolArgs(call.function.arguments) });
        }
      }
    } else if (msg.role === "tool" && typeof msg.content === "string") {
      const matched = callsById.get(msg.tool_call_id);
      const name = msg.name || matched?.name;
      if (!name) continue;
      const ok = msg.is_error !== true && !/^Error(?:\b|[\s:])/iu.test(msg.content.trimStart());
      for (const candidate of pathsFromScheduleTool({ name, args: matched?.args ?? {}, ok, output: msg.content })) {
        add(candidate);
      }
    }
  }
  for (const mediaPath of [...(input.deliveredMedia ?? []), ...(input.response?.media ?? [])]) add(mediaPath);
  return { summary, artifacts };
}

function parseToolArgs(raw: unknown): Record<string, unknown> {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw as Record<string, unknown>;
  if (typeof raw !== "string") return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch { return {}; }
}

function resolveDeliverablePath(cwd: string | undefined, target: string): string | null {
  const trimmed = target.trim();
  if (!trimmed || trimmed.includes("\0")) return null;
  if (path.isAbsolute(trimmed)) return path.normalize(trimmed);
  if (!cwd || !path.isAbsolute(cwd)) return null;
  return path.resolve(cwd, trimmed);
}
