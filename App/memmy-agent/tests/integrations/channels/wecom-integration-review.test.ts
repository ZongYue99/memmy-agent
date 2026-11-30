import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type WebSocket from "ws";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "../../../src/config/loader.js";
import { MessageBus, OutboundMessage } from "../../../src/core/runtime-messages/index.js";
import { createChannelAdmin } from "../../../src/entrypoints/frontend-bridge/channels-api.js";
import { ChannelManager } from "../../../src/integrations/channels/manager.js";
import { WecomChannel } from "../../../src/integrations/channels/wecom.js";

// Load the writer across the backend's separate TypeScript project boundary.
const { patchChannelConfigInMemmyConfig } = await vi.importActual<{
  patchChannelConfigInMemmyConfig(name: string, patch: Record<string, unknown>, configPath: string): Promise<void>;
}>(path.resolve(import.meta.dirname, "../../../../backend/src/infrastructure/memmy-config/index.ts"));

// Exercise the real connector and runtime, replacing only the external socket.
class Peer extends EventEmitter {
  readyState = 1;
  frames: Array<{ cmd: string; headers: { req_id: string }; body: any }> = [];
  constructor() { super(); queueMicrotask(() => this.emit("open")); }
  send(raw: string, callback?: (error?: Error) => void): void {
    const frame = JSON.parse(raw);
    this.frames.push(frame);
    const body = frame.cmd === "aibot_upload_media_init" ? { upload_id: "upload" }
      : frame.cmd === "aibot_upload_media_finish" ? { media_id: "media" } : undefined;
    queueMicrotask(() => {
      callback?.();
      this.emit("message", Buffer.from(JSON.stringify({ headers: frame.headers, errcode: 0, body })));
    });
  }
  terminate(): void { this.readyState = 3; this.emit("close"); }
  close(): void { this.terminate(); }
  receive(id: string, chatType = "single"): void {
    this.emit("message", Buffer.from(JSON.stringify({ cmd: "aibot_msg_callback", headers: { req_id: id }, body: {
      msgid: id, chattype: chatType, chatid: "group", from: { userid: "employee" }, msgtype: "text", text: { content: id },
    } })));
  }
}
let root: string;
const channels: WecomChannel[] = [];
const managers: ChannelManager[] = [];
beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "wecom-integration-review-"));
  vi.stubEnv("MEMMY_AGENT_DATA_DIR", root);
  vi.stubEnv("MEMMY_CONFIG", path.join(root, "config.json"));
});
afterEach(async () => {
  for (const manager of managers.splice(0)) await manager.stopAll();
  for (const channel of channels.splice(0)) await channel.stop();
  vi.restoreAllMocks(); vi.unstubAllEnvs();
  fs.rmSync(root, { recursive: true, force: true });
});
function transport(bus = new MessageBus(), config: Record<string, unknown> = {}) {
  let peer!: Peer;
  const channel = new WecomChannel({ botId: "bot", secret: "secret", allowFrom: ["employee"], ...config }, bus, {
    dataDir: root, createWebSocket: () => (peer = new Peer()) as unknown as WebSocket,
  });
  channels.push(channel);
  return { channel, peer: () => peer, bus };
}

describe("WeCom full runtime integration review", () => {
  it("loads desktop-written credentials into the runtime and reports authenticated status without secrets", async () => {
    const configPath = path.join(root, "config.json");
    await patchChannelConfigInMemmyConfig("wecom", { enabled: true, botId: "bot", secret: "secret", allowFrom: ["employee"] }, configPath);
    const manager = new ChannelManager(loadConfig(configPath), new MessageBus());
    managers.push(manager);
    const section = manager.channelSection("wecom");
    expect(section).toMatchObject({ enabled: true, botId: "bot", secret: "secret" });
    const target = transport(manager.bus, section);
    vi.spyOn(manager, "buildChannel").mockReturnValue(target.channel);
    const admin = createChannelAdmin(manager, { loadChannelSection: () => section });
    expect(await admin.configure("wecom")).toEqual({ status: "connected", running: true });
    expect(target.peer().frames[0]).toMatchObject({ cmd: "aibot_subscribe", body: { bot_id: "bot", secret: "secret" } });
    expect(admin.status().connections).toContainEqual(expect.objectContaining({ provider: "wecom", status: "connected" }));
    expect(JSON.stringify(admin.status())).not.toContain("secret");
    await patchChannelConfigInMemmyConfig("wecom", { enabled: false }, configPath);
    expect(new ChannelManager(loadConfig(configPath), new MessageBus()).channelSection("wecom").enabled).toBe(false);
    await admin.stop("wecom");
    expect(target.peer().readyState).toBe(3);
    expect(manager.channelSection("wecom")).toMatchObject({ enabled: false, botId: "bot", secret: "secret" });
    expect(admin.status().connections.some(connection => connection.provider === "wecom")).toBe(false);
    await admin.stop("wecom");
    expect(admin.status().connections.some(connection => connection.provider === "wecom")).toBe(false);
  });

  it("clears enabled runtime state when reloading disabled channel configuration", async () => {
    const manager = new ChannelManager({ channels: { wecom: { enabled: true, botId: "bot", secret: "secret" } } }, new MessageBus());
    managers.push(manager);
    const target = transport(manager.bus);
    vi.spyOn(manager, "buildChannel").mockReturnValue(target.channel);
    await manager.configureChannel("wecom", { enabled: true, botId: "bot", secret: "secret" });
    const admin = createChannelAdmin(manager, { loadChannelSection: () => ({ enabled: false, botId: "bot", secret: "secret" }) });
    expect(await admin.configure("wecom")).toEqual({ status: "disabled", running: false });
    expect(admin.status().connections.some(connection => connection.provider === "wecom")).toBe(false);
  });

  it("delivers queued replies when WeCom is the first channel enabled after startup", async () => {
    const bus = new MessageBus();
    const manager = new ChannelManager({ channels: {} }, bus); managers.push(manager);
    await manager.startAll();
    const target = transport(bus);
    vi.spyOn(manager, "buildChannel").mockReturnValue(target.channel);
    await manager.configureChannel("wecom", { enabled: true, botId: "bot", secret: "secret" });
    await bus.publishOutbound(new OutboundMessage({ channel: "wecom", chatId: "employee", content: "queued reply" }));
    await vi.waitFor(() => expect(target.peer().frames).toContainEqual(expect.objectContaining({ cmd: "aibot_send_msg" })));
  });

  it("keeps distinct streams in the same group out of each other's callback", async () => {
    const bus = new MessageBus();
    const manager = new ChannelManager({ channels: {} }, bus);
    const first = new OutboundMessage({ channel: "wecom", chatId: "group", content: "first", metadata: { streamDelta: true, streamId: "turn-1", wecomReqId: "request-1" } });
    const second = new OutboundMessage({ channel: "wecom", chatId: "group", content: "second", metadata: { streamDelta: true, streamId: "turn-2", wecomReqId: "request-2" } });
    await bus.publishOutbound(second);
    const [combined, pending] = manager.coalesceStreamDeltas(first);
    expect(combined.content).toBe("first");
    expect(pending).toEqual([second]);
  });

  it("routes direct/group messages and finishes long Unicode replies against the original callback", async () => {
    const target = transport(); await target.channel.start();
    target.peer().receive("first", "group");
    const first = await target.bus.consumeInbound();
    expect(first.chatId).toBe("group");
    expect(first.metadata).toMatchObject({ wantsStream: true, message_id: "first", chatType: "group" });
    target.peer().receive("newer", "group");
    await target.bus.consumeInbound();
    target.peer().receive("direct");
    expect((await target.bus.consumeInbound()).chatId).toBe("employee");
    const metadata = { ...first.metadata, streamId: "turn-1" };
    const text = "你好🌱".repeat(2200);
    await target.channel.sendDelta("group", text.slice(0, 400), metadata);
    await target.channel.sendDelta("group", text.slice(400), { ...metadata, streamEnd: true });
    const replies = target.peer().frames.filter(frame => frame.body.msgtype === "stream");
    expect(replies.every(frame => frame.headers.req_id === "first")).toBe(true);
    expect(replies[0]!.body.stream.finish).toBe(false);
    const finals = replies.filter(frame => frame.body.stream.finish);
    expect(finals.map(frame => frame.body.stream.content).join("")).toBe(text);
    expect(finals.every(frame => Array.from(frame.body.stream.content).length <= 5000)).toBe(true);
    const file = path.join(root, "report.txt"); fs.writeFileSync(file, "attachment content");
    await target.channel.send(new OutboundMessage({ channel: "wecom", chatId: "group", content: "", media: [file], metadata: { ...first.metadata, turnId: "attachment-turn" } }));
    expect(target.peer().frames.at(-1)).toMatchObject({ cmd: "aibot_respond_msg", headers: { req_id: "first" }, body: { msgtype: "file", file: { media_id: "media" } } });
  });
});
