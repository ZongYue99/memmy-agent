import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { OutboundMessage } from "../../../src/core/runtime-messages/index.js";
import { MessageBus } from "../../../src/core/runtime-messages/queue.js";
import {
  WECOM_UPLOAD_MAX_BYTES,
  WecomChannel,
  WecomConfig,
  guessWecomMediaType,
  sanitizeFilename,
} from "../../../src/integrations/channels/wecom.js";

const wecomSdkMock = vi.hoisted(() => {
  const api: any = { instances: [] as any[] };
  function WSClient(this: any, opts: any) {
    this.opts = opts;
    this.handlers = new Map<string, any>();
    this.on = vi.fn((event: string, handler: any) => {
      this.handlers.set(event, handler);
      return this;
    });
    this.connect = vi.fn(async () => undefined);
    this.disconnect = vi.fn(async () => undefined);
    this.close = vi.fn(async () => undefined);
    api.instances.push(this);
  }
  api.WSClient = vi.fn(WSClient);
  api.reset = () => {
    api.instances = [];
    api.WSClient.mockClear();
    api.WSClient.mockImplementation(WSClient);
  };
  return api;
});

vi.mock("@wecom/aibot-node-sdk", () => ({ WSClient: wecomSdkMock.WSClient }));

const oldConfig = process.env.MEMMY_CONFIG;
const roots: string[] = [];

function tmpRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "memmy-wecom-"));
  roots.push(root);
  process.env.MEMMY_CONFIG = path.join(root, "config.yaml");
  return root;
}

afterEach(() => {
  vi.restoreAllMocks();
  wecomSdkMock.reset();
  process.env.MEMMY_CONFIG = oldConfig;
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

class FakeWeComClient {
  downloadCalls: any[] = [];
  downloadResult: { buffer: Buffer | null; filename?: string } = { buffer: null };
  replyCalls: any[] = [];
  replyStreamCalls: any[] = [];
  sendMessageCalls: any[] = [];
  welcomeCalls: any[] = [];
  replyStreamThrows = false;
  uploadMedia = vi.fn(async (_data: Buffer, _options: { type: string; filename: string }) => ({ media_id: "media_123" }));
  async downloadFile(url: string, key: string): Promise<{ buffer: Buffer | null; filename?: string }> {
    this.downloadCalls.push([url, key]);
    return this.downloadResult;
  }
  async reply(...args: any[]): Promise<void> {
    this.replyCalls.push(args);
  }
  async replyStream(...args: any[]): Promise<void> {
    if (this.replyStreamThrows) throw new Error("boom");
    this.replyStreamCalls.push(args);
  }
  async sendMessage(...args: any[]): Promise<void> {
    this.sendMessageCalls.push(args);
  }
  async replyWelcome(...args: any[]): Promise<void> {
    this.welcomeCalls.push(args);
  }
}

class FakeFrame {
  body: any;
  constructor(body: any = {}) {
    this.body = body;
  }
}

function makeChannel(allowFrom: string[] = ["*"]): WecomChannel {
  return new WecomChannel(new WecomConfig({ enabled: true, botId: "b", secret: "s", allowFrom }), new MessageBus());
}

describe("WeCom runtime startup", () => {
  it("creates the default WeCom AI Bot WS client", async () => {
    const channel = new WecomChannel(new WecomConfig({ botId: "bot-id", secret: "secret", allowFrom: ["*"] }), new MessageBus());

    await channel.start();

    expect(wecomSdkMock.WSClient).toHaveBeenCalledWith({ botId: "bot-id", secret: "secret" });
    expect(wecomSdkMock.instances[0].on).toHaveBeenCalledWith("message.text", expect.any(Function));
    expect(wecomSdkMock.instances[0].connect).toHaveBeenCalled();
    expect(channel.running).toBe(false);
    await wecomSdkMock.instances[0].handlers.get("authenticated")();
    expect(channel.running).toBe(true);
    await wecomSdkMock.instances[0].handlers.get("error")(new Error("credentials must not leak"));
    expect(channel.lastError).toContain("connection failed");
    expect(channel.lastError).not.toContain("credentials must not leak");
    await wecomSdkMock.instances[0].handlers.get("disconnected")();
    expect(channel.running).toBe(false);
    await wecomSdkMock.instances[0].handlers.get("authenticated")();
    expect(channel.lastError).toBeNull();
    await channel.stop();
    expect(channel.running).toBe(false);
    expect(channel.client).toBeNull();
  });
});

describe("WeCom helpers", () => {
  it("strips path traversal from filenames", () => {
    expect(sanitizeFilename("../../etc/passwd")).toBe("passwd");
  });

  it("keeps Chinese characters in filenames", () => {
    expect(sanitizeFilename("\u6587\u4ef6\uff081\uff09.jpg")).toBe("\u6587\u4ef6\uff081\uff09.jpg");
  });

  it("returns an empty string for empty filenames", () => {
    expect(sanitizeFilename("")).toBe("");
  });

  it("classifies image media by extension", () => {
    for (const ext of [".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"]) {
      expect(guessWecomMediaType(`photo${ext}`)).toBe("image");
    }
  });

  it("classifies video media by extension", () => {
    for (const ext of [".mp4", ".avi", ".mov"]) expect(guessWecomMediaType(`video${ext}`)).toBe("video");
  });

  it("classifies voice media by extension", () => {
    for (const ext of [".amr", ".mp3", ".wav", ".ogg"]) expect(guessWecomMediaType(`audio${ext}`)).toBe("voice");
  });

  it("falls back to file media for document extensions", () => {
    for (const ext of [".pdf", ".doc", ".xlsx", ".zip"]) expect(guessWecomMediaType(`doc${ext}`)).toBe("file");
  });

  it("classifies media extensions case-insensitively", () => {
    expect(guessWecomMediaType("photo.PNG")).toBe("image");
    expect(guessWecomMediaType("photo.Jpg")).toBe("image");
  });
});

describe("WeCom media download", () => {
  it("downloads and saves media with a sanitized path", async () => {
    const root = tmpRoot();
    const channel = makeChannel();
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: Buffer.from("\x89PNG\r\nfake image"), filename: "raw_photo.png" };
    channel.client = client;

    const saved = await channel.downloadAndSaveMedia("https://example.com/img.png", "aes-key", "image", "../../../photo.png");

    expect(path.dirname(path.dirname(saved!))).toBe(path.join(root, "media", "wecom"));
    expect(fs.existsSync(saved!)).toBe(true);
    expect(path.basename(saved!)).toBe("photo.png");
    expect(client.downloadCalls).toEqual([["https://example.com/img.png", "aes-key"]]);
  });

  it("rejects oversized downloaded media", async () => {
    tmpRoot();
    const channel = makeChannel();
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: Buffer.alloc(WECOM_UPLOAD_MAX_BYTES + 1), filename: "big.bin" };
    channel.client = client;

    await expect(channel.downloadAndSaveMedia("https://example.com/big.bin", "key", "file", "big.bin")).resolves.toBeNull();
  });

  it("returns null when the SDK download fails", async () => {
    tmpRoot();
    const channel = makeChannel();
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: null };
    channel.client = client;

    await expect(channel.downloadAndSaveMedia("https://example.com/fail.png", "key", "image")).resolves.toBeNull();
  });
});

describe("WeCom media upload", () => {
  it("uses the public SDK upload API", async () => {
    const root = tmpRoot();
    const file = path.join(root, "photo.png");
    fs.writeFileSync(file, "image data");
    const client = new FakeWeComClient();
    await expect(makeChannel().uploadMediaWs(client, file)).resolves.toEqual(["media_123", "image"]);
    expect(client.uploadMedia).toHaveBeenCalledWith(Buffer.from("image data"), { type: "image", filename: "photo.png" });
  });

  it("rejects oversized files before calling the SDK", async () => {
    const root = tmpRoot();
    const file = path.join(root, "large.bin");
    fs.closeSync(fs.openSync(file, "w"));
    fs.truncateSync(file, WECOM_UPLOAD_MAX_BYTES + 1);
    const client = new FakeWeComClient();
    await expect(makeChannel().uploadMediaWs(client, file)).resolves.toEqual([null, null]);
    expect(client.uploadMedia).not.toHaveBeenCalled();
  });

  it("handles upload failures and missing media IDs", async () => {
    const root = tmpRoot();
    const file = path.join(root, "doc.txt");
    fs.writeFileSync(file, "hello");
    const client = new FakeWeComClient();
    client.uploadMedia.mockRejectedValueOnce(new Error("upload failed"));
    await expect(makeChannel().uploadMediaWs(client, file)).resolves.toEqual([null, null]);
    client.uploadMedia.mockResolvedValueOnce({ media_id: "" });
    await expect(makeChannel().uploadMediaWs(client, file)).resolves.toEqual([null, null]);
  });
});

describe("WeCom send", () => {
  it("uses replyStream for text when a frame is stored", async () => {
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;
    channel.generateReqId = (prefix) => `req-${prefix}`;
    channel.chatFrames.chat1 = new FakeFrame();

    await channel.send(new OutboundMessage({ channel: "wecom", chatId: "chat1", content: "hello" }));

    expect(client.replyStreamCalls).toHaveLength(1);
    expect(client.replyStreamCalls[0][2]).toBe("hello");
  });

  it("finishes standalone progress messages without leaving orphaned streams", async () => {
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;
    channel.generateReqId = (prefix) => `req-${prefix}`;
    channel.chatFrames.chat1 = new FakeFrame();

    await channel.send(new OutboundMessage({ channel: "wecom", chatId: "chat1", content: "thinking...", metadata: { agentProgress: true } }));

    expect(client.replyStreamCalls[0][2]).toBe("thinking...");
    expect(client.replyStreamCalls[0][3]).toBe(true);
  });

  it("uses proactive sendMessage when no frame is stored", async () => {
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;

    await channel.send(new OutboundMessage({ channel: "wecom", chatId: "chat1", content: "proactive msg" }));

    expect(client.sendMessageCalls).toEqual([["chat1", { msgtype: "markdown", markdown: { content: "proactive msg" } }]]);
  });

  it("uploads and sends media before final text", async () => {
    const root = tmpRoot();
    const file = path.join(root, "photo.png");
    fs.writeFileSync(file, "png");
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;
    channel.generateReqId = (prefix) => `req-${prefix}`;
    channel.chatFrames.chat1 = new FakeFrame();

    await channel.send(new OutboundMessage({ channel: "wecom", chatId: "chat1", content: "see image", media: [file] }));

    expect(client.replyCalls[0][1]).toEqual({ msgtype: "image", image: { media_id: "media_123" } });
    expect(client.replyStreamCalls).toHaveLength(1);
    expect(client.replyStreamCalls[0][2]).toBe("see image");
  });

  it("skips missing media files and still sends text", async () => {
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;
    channel.generateReqId = (prefix) => `req-${prefix}`;
    channel.chatFrames.chat1 = new FakeFrame();

    await channel.send(new OutboundMessage({ channel: "wecom", chatId: "chat1", content: "hello", media: ["/nonexistent/file.png"] }));

    expect(client.replyCalls).toEqual([]);
    expect(client.replyStreamCalls).toHaveLength(1);
  });

  it("swallows platform send exceptions", async () => {
    const channel = makeChannel();
    const client = new FakeWeComClient();
    client.replyStreamThrows = true;
    channel.client = client;
    channel.chatFrames.chat1 = new FakeFrame();

    await expect(channel.send(new OutboundMessage({ channel: "wecom", chatId: "chat1", content: "fail test" }))).resolves.toBeUndefined();
  });
});

describe("WeCom inbound processing", () => {
  it("processes text messages with correct bus fields", async () => {
    const channel = makeChannel(["user1"]);
    channel.client = new FakeWeComClient();

    await channel.processMessage(new FakeFrame({ msgid: "msg_text_1", chatid: "chat1", chattype: "single", from: { userid: "user1" }, text: { content: "hello wecom" } }), "text");

    const msg = await channel.bus.consumeInbound();
    expect(msg.senderId).toBe("user1");
    expect(msg.chatId).toBe("user1");
    expect(msg.content).toBe("hello wecom");
    expect(msg.metadata.msgType).toBe("text");
  });

  it("ignores unauthorized enter-chat events before welcome", async () => {
    const channel = makeChannel(["allowed"]);
    const client = new FakeWeComClient();
    channel.client = client;
    channel.config.welcomeMessage = "hello";

    await channel.onEnterChat(new FakeFrame({ chatid: "blocked" }));

    expect(client.welcomeCalls).toEqual([]);
  });

  it("ignores unauthorized senders before downloading media", async () => {
    const channel = makeChannel(["allowed"]);
    const client = new FakeWeComClient();
    channel.client = client;

    await channel.processMessage(new FakeFrame({ msgid: "blocked", chatid: "chat1", from: { userid: "blocked" }, image: { url: "https://example.com/img.png", aeskey: "key123" } }), "image");

    expect(client.downloadCalls).toEqual([]);
    expect(channel.bus.inbound.size).toBe(0);
  });

  it("processes image messages with downloaded media paths", async () => {
    const root = tmpRoot();
    const channel = makeChannel(["user1"]);
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: Buffer.from("\x89PNG\r\n"), filename: "photo.png" };
    channel.client = client;

    await channel.processMessage(new FakeFrame({ msgid: "msg_img_1", chatid: "chat1", from: { userid: "user1" }, image: { url: "https://example.com/img.png", aeskey: "key123" } }), "image");

    const msg = await channel.bus.consumeInbound();
    expect(msg.media).toHaveLength(1);
    expect(path.basename(msg.media[0]!)).toBe("photo.png");
    expect(path.dirname(path.dirname(msg.media[0]!))).toBe(path.join(root, "media", "wecom"));
    expect(msg.content).toContain("[image: photo.png]");
  });

  it("processes file messages with downloaded media paths", async () => {
    const root = tmpRoot();
    const channel = makeChannel(["user1"]);
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: Buffer.from("%PDF-1.4 fake"), filename: "report.pdf" };
    channel.client = client;

    await channel.processMessage(new FakeFrame({ msgid: "msg_file_1", chatid: "chat1", from: { userid: "user1" }, file: { url: "https://example.com/report.pdf", aeskey: "key456", name: "report.pdf" } }), "file");

    const msg = await channel.bus.consumeInbound();
    expect(msg.media).toHaveLength(1);
    expect(path.basename(msg.media[0]!)).toBe("report.pdf");
    expect(path.dirname(path.dirname(msg.media[0]!))).toBe(path.join(root, "media", "wecom"));
    expect(msg.content).toContain("[file: report.pdf]");
  });

  it("uses the SDK filename when a file message omits name", async () => {
    const root = tmpRoot();
    const channel = makeChannel(["user1"]);
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: Buffer.from("%PDF-1.4 fake"), filename: "real_name.pdf" };
    channel.client = client;

    await channel.processMessage(new FakeFrame({ msgid: "msg_file_2", chatid: "chat1", from: { userid: "user1" }, file: { url: "https://example.com/x", aeskey: "key456" } }), "file");

    const msg = await channel.bus.consumeInbound();
    expect(msg.media).toHaveLength(1);
    expect(path.basename(msg.media[0]!)).toBe("real_name.pdf");
    expect(path.dirname(path.dirname(msg.media[0]!))).toBe(path.join(root, "media", "wecom"));
    expect(msg.content).toContain("[file: real_name.pdf]");
  });

  it("processes voice messages with transcribed content", async () => {
    const channel = makeChannel(["user1"]);
    channel.client = new FakeWeComClient();

    await channel.processMessage(new FakeFrame({ msgid: "msg_voice_1", chatid: "chat1", from: { userid: "user1" }, voice: { content: "transcribed text here" } }), "voice");

    const msg = await channel.bus.consumeInbound();
    expect(msg.content).toContain("[voice]");
    expect(msg.content).toContain("transcribed text here");
  });

  it("processes mixed text and image messages", async () => {
    const root = tmpRoot();
    const channel = makeChannel(["user1"]);
    const client = new FakeWeComClient();
    client.downloadResult = { buffer: Buffer.from("\x89PNG\r\n"), filename: "photo.png" };
    channel.client = client;

    await channel.processMessage(
      new FakeFrame({
        msgid: "msg_mixed_1",
        chatid: "chat1",
        msgtype: "mixed",
        from: { userid: "user1" },
        mixed: { msg_item: [{ msgtype: "text", text: { content: "hello wecom" } }, { msgtype: "image", image: { url: "https://example.com/img.png", aeskey: "key123" } }] },
      }),
      "mixed",
    );

    const msg = await channel.bus.consumeInbound();
    expect(msg.senderId).toBe("user1");
    expect(msg.chatId).toBe("user1");
    expect(msg.content).toContain("hello wecom");
    expect(msg.content).toContain("[image: photo.png]");
    expect(msg.metadata.msgType).toBe("mixed");
    expect(msg.media).toHaveLength(1);
    expect(path.basename(msg.media[0]!)).toBe("photo.png");
    expect(path.dirname(path.dirname(msg.media[0]!))).toBe(path.join(root, "media", "wecom"));
  });

  it("deduplicates repeated message ids", async () => {
    const channel = makeChannel(["user1"]);
    channel.client = new FakeWeComClient();
    const frame = new FakeFrame({ msgid: "msg_dup_1", chatid: "chat1", from: { userid: "user1" }, text: { content: "once" } });

    await channel.processMessage(frame, "text");
    await channel.processMessage(frame, "text");

    expect((await channel.bus.consumeInbound()).content).toBe("once");
    expect(channel.bus.inbound.size).toBe(0);
  });

  it("skips messages with empty content", async () => {
    const channel = makeChannel(["user1"]);
    channel.client = new FakeWeComClient();

    await channel.processMessage(new FakeFrame({ msgid: "msg_empty_1", chatid: "chat1", from: { userid: "user1" }, text: { content: "" } }), "text");

    expect(channel.bus.inbound.size).toBe(0);
  });
});

describe("WeCom SDK event and streaming contracts", () => {
  it("subscribes only to typed messages so generic SDK events cannot swallow images", async () => {
    const channel = makeChannel();
    await channel.start();
    const client = wecomSdkMock.instances[0];
    expect(client.handlers.has("message")).toBe(false);
    expect(client.handlers.has("event")).toBe(false);
    const process = vi.spyOn(channel, "processMessage").mockResolvedValue();
    client.handlers.get("message.image")({ body: { msgtype: "image" } });
    expect(process).toHaveBeenCalledWith({ body: { msgtype: "image" } }, "image");
    await channel.stop();
  });

  it("reuses a stream ID, accumulates deltas and serializes a boolean finish via the real SDK", async () => {
    const { WSClient } = await vi.importActual<typeof import("@wecom/aibot-node-sdk")>("@wecom/aibot-node-sdk");
    const client = new WSClient({ botId: "test", secret: "test" });
    const reply = vi.spyOn(client, "reply").mockResolvedValue({ errcode: 0 } as any);
    const channel = makeChannel();
    channel.client = client;
    channel.chatFrames.chat1 = { headers: { req_id: "newer-message" } };
    const metadata = { streamId: "turn-1", wecomReqId: "original-message", wecomCallbackAt: Date.now() };
    await channel.sendDelta("chat1", "Hello", metadata);
    await channel.sendDelta("chat1", " world", metadata);
    await channel.sendDelta("chat1", "", { ...metadata, streamEnd: true });
    const bodies = reply.mock.calls.map((call) => call[1] as any);
    expect(bodies.map((body) => body.stream.content)).toEqual(["Hello", "Hello world", "Hello world"]);
    expect(bodies.map((body) => body.stream.finish)).toEqual([false, false, true]);
    expect(new Set(bodies.map((body) => body.stream.id)).size).toBe(1);
    expect(reply.mock.calls.every(([frame]) => frame.headers.req_id === "original-message")).toBe(true);
    await channel.sendDelta("chat1", "Next", { ...metadata, streamId: "turn-2", streamEnd: true });
    expect((reply.mock.calls[3]![1] as any).stream.id).not.toBe(bodies[0].stream.id);
    await channel.stop();
  });

  it("preserves long replies and uses proactive delivery after callbacks expire", async () => {
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;
    const metadata = { streamId: "long", wecomReqId: "req", wecomCallbackAt: Date.now() };
    const content = "中".repeat(11000);
    await channel.sendDelta("chat1", content, metadata);
    await channel.sendDelta("chat1", "", { ...metadata, streamEnd: true });
    const finals = client.replyStreamCalls.filter((call) => call[3] === true);
    expect(finals.map((call) => call[2]).join("")).toBe(content);
    expect(finals.every((call) => call[2].length <= 5000)).toBe(true);
    await channel.sendDelta("chat1", "scheduled", { ...metadata, wecomCallbackAt: Date.now() - 25 * 3600_000, streamEnd: true });
    expect(client.sendMessageCalls[0]).toEqual(["chat1", { msgtype: "markdown", markdown: { content: "scheduled" } }]);
  });

  it("separates group routing from sender authorization and enables streaming", async () => {
    const channel = makeChannel(["user1"]);
    await channel.processMessage({ headers: { req_id: "group-request" }, body: {
      msgid: "group-message", chattype: 2, chatid: "group1", from: { userid: "user1" }, text: { content: "hello" },
    } }, "text");
    const msg = await channel.bus.consumeInbound();
    expect(msg.chatId).toBe("group1");
    expect(msg.metadata).toMatchObject({ chatType: "group", wantsStream: true, wecomReqId: "group-request" });
  });

  it("authorizes enter-chat events by sender even without a chat ID", async () => {
    const channel = makeChannel(["user1"]);
    const client = new FakeWeComClient();
    channel.client = client;
    channel.config.welcomeMessage = "welcome";
    const frame = { headers: { req_id: "welcome" }, body: { from: { userid: "user1" } } };
    await channel.onEnterChat(frame);
    expect(client.welcomeCalls).toEqual([[frame, { msgtype: "text", text: { content: "welcome" } }]]);
  });

  it("keeps files with the same name from different messages separate", async () => {
    tmpRoot();
    const channel = makeChannel();
    const client = new FakeWeComClient();
    channel.client = client;
    client.downloadResult = { buffer: Buffer.from("first"), filename: "report.txt" };
    const first = await channel.downloadAndSaveMedia("https://example.com/1", "key", "file");
    client.downloadResult = { buffer: Buffer.from("second"), filename: "report.txt" };
    const second = await channel.downloadAndSaveMedia("https://example.com/2", "key", "file");
    expect(first).not.toBe(second);
    expect(fs.readFileSync(first!, "utf8")).toBe("first");
    expect(fs.readFileSync(second!, "utf8")).toBe("second");
  });
});
