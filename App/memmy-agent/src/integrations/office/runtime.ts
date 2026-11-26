import fs from "node:fs";
import path from "node:path";
import { loadConfig } from "../../config/loader.js";
import { getDataDir } from "../../config/paths.js";
import { OfficeIntegrations } from "./office-integrations.js";

let refreshSequence = 0;
let current: { root: string; service: OfficeIntegrations; instructions: string } | undefined;
export function officeRuntime(): OfficeIntegrations {
  const root = getDataDir();
  if (current?.root !== root) {
    if (current) void current.service.dispose();
    current = {
      root,
      instructions: "",
      service: new OfficeIntegrations({
        getStateDirectory: () => root,
        getChannelConfig: (provider) =>
          provider === "dingtalk" ? (loadConfig().channels.modelExtra.dingtalk ?? null) : null,
      }),
    };
  }
  return current.service;
}
export async function refreshOfficeInstructions(): Promise<void> {
  if (!current && !fs.existsSync(path.join(getDataDir(), "office-integrations"))) return;
  const service = officeRuntime();
  const snapshot = current!;
  const sequence = ++refreshSequence;
  snapshot.instructions = "";
  const binding = await service.getEngineBinding();
  if (current === snapshot && sequence === refreshSequence)
    snapshot.instructions = binding.instructions;
}
export function officeInstructions(): string {
  return current && current.root === getDataDir() ? current.instructions : "";
}
export async function disposeOfficeRuntime(): Promise<void> {
  const service = current?.service;
  current = undefined;
  await service?.dispose();
}
