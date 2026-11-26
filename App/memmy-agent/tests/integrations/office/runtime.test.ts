import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import {
  officeRuntime,
  officeInstructions,
  refreshOfficeInstructions,
  disposeOfficeRuntime,
} from "../../../src/integrations/office/runtime.js";
import { ContextBuilder } from "../../../src/core/agent-runtime/context.js";

const mock = vi.hoisted(() => ({
  accountId: "first-account",
  instances: [] as any[],
  binding: vi.fn(async () => ({ instructions: "" })),
}));
vi.mock("../../../src/config/loader.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../../../src/config/loader.js")>();
  return {
    ...original,
    loadConfig: () => ({ app: { userId: mock.accountId }, channels: { modelExtra: {} } }),
  };
});
vi.mock("../../../src/integrations/office/office-integrations.js", () => ({
  OfficeIntegrations: class {
    dispose = vi.fn(async () => undefined);
    getEngineBinding = mock.binding;
    constructor(readonly options: any) {
      mock.instances.push(this);
    }
  },
}));
const roots: string[] = [];
afterEach(async () => {
  await disposeOfficeRuntime();
  await Promise.all(roots.splice(0).map((root) => fs.rm(root, { recursive: true, force: true })));
  mock.instances = [];
  mock.accountId = "first-account";
  mock.binding.mockReset();
  mock.binding.mockResolvedValue({ instructions: "" });
  vi.unstubAllEnvs();
});
async function root() {
  const value = await fs.mkdtemp(path.join(os.tmpdir(), "ding-office-binding-"));
  roots.push(value);
  vi.stubEnv("MEMMY_AGENT_DATA_DIR", value);
  return value;
}
it("exposes verified office CLI instructions to the agent, and removes them after disabling", async () => {
  const workspace = await root();
  officeRuntime();
  mock.binding.mockResolvedValue({
    instructions: "Use '/private/account/dws' --profile corp:user. Skills: /private/account/skills",
  });
  await refreshOfficeInstructions();
  const context = new ContextBuilder({ workspace });
  expect(
    context.buildSystemPromptSections().find((section) => section.id === "office-integrations")
      ?.content,
  ).toContain("--profile corp:user");
  mock.binding.mockResolvedValue({ instructions: "" });
  await refreshOfficeInstructions();
  expect(
    context.buildSystemPromptSections().some((section) => section.id === "office-integrations"),
  ).toBe(false);
});
it("does not expose the previous data directory's office account after an account switch", async () => {
  await root();
  const previous = officeRuntime();
  mock.binding.mockResolvedValue({ instructions: "previous-account" });
  await refreshOfficeInstructions();
  await root();
  expect(officeInstructions()).toBe("");
  mock.binding.mockResolvedValue({ instructions: "new-account" });
  await refreshOfficeInstructions();
  expect(previous.dispose).toHaveBeenCalledOnce();
  expect(officeInstructions()).toBe("new-account");
});
it("does not let a late binding refresh restore disabled capabilities", async () => {
  await root();
  officeRuntime();
  let finish!: (binding: { instructions: string }) => void;
  mock.binding.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const old = refreshOfficeInstructions();
  mock.binding.mockResolvedValue({ instructions: "" });
  await refreshOfficeInstructions();
  finish({ instructions: "stale-account" });
  await old;
  expect(officeInstructions()).toBe("");
});

it("isolates office credentials when users switch within the same runtime directory", async () => {
  await root();
  const previous = officeRuntime();
  const firstDirectory = mock.instances[0].options.getStateDirectory();
  mock.binding.mockResolvedValue({ instructions: "first-account-authorization" });
  await refreshOfficeInstructions();
  mock.accountId = "second-account";
  expect(officeInstructions()).toBe("");
  officeRuntime();
  const secondDirectory = mock.instances[1].options.getStateDirectory();
  expect(firstDirectory).not.toBe(secondDirectory);
  expect(firstDirectory).not.toContain("first-account");
  expect(previous.dispose).toHaveBeenCalledOnce();
  expect(officeInstructions()).toBe("");
});
