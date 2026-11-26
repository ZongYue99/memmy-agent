// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ConnectChannelModal } from "../connect-channel-modal.js";
import { I18nProvider } from "../../i18n/i18n-provider.js";
import type { ChannelsClient } from "../../api/channels-client.js";
import type { IntegrationMeta } from "../../integrations/integration-meta.js";
import type { IntegrationConnection } from "../../integrations/connection-state.js";

const channel: IntegrationMeta = {
  slug: "wecom", name: "WeCom", description: "WeCom", category: "Chat", permissionLabel: "Messages",
  authKind: "apiKey", surface: "channel", identity: "channel:wecom", isChannel: true,
};
let root: Root;
let client: ChannelsClient;
const onChanged = vi.fn();
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  root = createRoot(document.createElement("div"));
  onChanged.mockClear();
  client = {
    listDefinitions: vi.fn(async () => ({ channels: [] })), listConnections: vi.fn(async () => ({ connections: [] })),
    connect: vi.fn(async () => ({ status: "starting", connectionId: "channel-wecom-local" })),
    pollConnect: vi.fn(async () => ({ status: "connected", connectionId: "channel-wecom-local" })),
    disconnect: vi.fn(async () => undefined), reportConnectionEvent: vi.fn(async () => undefined),
  };
});
afterEach(async () => { await act(async () => root.unmount()); document.body.innerHTML = ""; vi.unstubAllGlobals(); });
async function render(connection?: IntegrationConnection) {
  await act(async () => root.render(<I18nProvider language="en-US"><ConnectChannelModal open channel={channel} client={client} connection={connection} onClose={vi.fn()} onChanged={onChanged} /></I18nProvider>));
}
async function click(label: string) {
  const button = [...document.querySelectorAll("button")].find(button => button.textContent?.includes(label));
  expect(button).toBeDefined();
  await act(async () => button!.click());
}
it("submits trimmed credentials, follows authentication refresh and disconnects without QR login", async () => {
  await render();
  expect(client.connect).not.toHaveBeenCalled();
  const inputs = document.querySelectorAll("input");
  expect(inputs).toHaveLength(2);
  expect(inputs[1]!.type).toBe("password");
  await act(async () => {
    for (const [index, input] of [...inputs].entries()) {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, index === 0 ? " bot " : " secret ");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
  });
  await click("Connect WeCom");
  expect(client.connect).toHaveBeenCalledExactlyOnceWith("wecom", { botId: "bot", secret: "secret" });
  expect(onChanged).toHaveBeenCalledOnce();
  expect(client.pollConnect).not.toHaveBeenCalled();
  await render({ id: "channel-wecom-local", toolkit: "wecom", status: "connected" });
  expect(document.body.textContent).toContain("Manage WeCom");
  expect(document.body.textContent).not.toContain("secret");
  await click("Disconnect");
  expect(client.disconnect).toHaveBeenCalledExactlyOnceWith("wecom");
  expect(client.connect).toHaveBeenCalledOnce();
});
it("does not submit missing credentials and displays the connection failure", async () => {
  await render();
  await click("Connect WeCom");
  expect(client.connect).not.toHaveBeenCalled();
  await render({ id: "channel-wecom-local", toolkit: "wecom", status: "error", lastError: "Bot authentication failed" });
  expect(document.body.textContent).toContain("Bot authentication failed");
});
