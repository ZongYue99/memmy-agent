import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { OutboundMessage } from "../../core/runtime-messages/index.js";
import { getMediaDir } from "../../config/paths.js";
import { splitMessage } from "../../utils/helpers.js";
import { BaseChannel } from "./base.js";

export const WECOM_AVAILABLE = true;
export const WECOM_UPLOAD_MAX_BYTES = 1024 * 1024 * 200;

const SAFE_NAME_RE = /[^\w.\-()[\]（）【】\u4e00-\u9fff]+/gu;
const IMAGE_EXTS = new Set([".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"]);
const VIDEO_EXTS = new Set([".mp4", ".avi", ".mov"]);
const AUDIO_EXTS = new Set([".amr", ".mp3", ".wav", ".ogg"]);
const MSG_TYPE_MAP: Record<string, string> = {
  image: "[image]",
  voice: "[voice]",
  file: "[file]",
  mixed: "[mixed content]",
};

function coalesce<T>(...values: Array<T | null | undefined>): T | undefined {
  for (const value of values) if (value !== undefined && value !== null) return value;
  return undefined;
}

function asArray(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : [];
}

export function sanitizeFilename(name: string): string {
  const base = path.basename(String(name || "").trim());
  return base.replace(SAFE_NAME_RE, "_").replace(/^[._ ]+|[._ ]+$/g, "");
}

export function guessWecomMediaType(filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  if (IMAGE_EXTS.has(ext)) return "image";
  if (VIDEO_EXTS.has(ext)) return "video";
  if (AUDIO_EXTS.has(ext)) return "voice";
  return "file";
}

export class WecomConfig {
  enabled = false;
  streaming = true;
  botId = "";
  secret = "";
  allowFrom: string[] = [];
  welcomeMessage = "";

  constructor(init: Partial<WecomConfig> & Record<string, any> = {}) {
    this.enabled = Boolean(coalesce(init.enabled, this.enabled));
    this.streaming = init.streaming ?? this.streaming;
    this.botId = coalesce(init.botId, this.botId) ?? "";
    this.secret = coalesce(init.secret, this.secret) ?? "";
    this.allowFrom = asArray(coalesce(init.allowFrom, this.allowFrom));
    this.welcomeMessage = coalesce(init.welcomeMessage, this.welcomeMessage) ?? "";
  }
}

export class WecomChannel extends BaseChannel {
  override name = "wecom";
  override displayName = "WeCom";
  override config: WecomConfig;
  client: any = null;
  processedMessageIds = new Map<string, null>();
  chatFrames: Record<string, any> = {};
  private streams = new Map<string, { id: string; text: string }>();
  generateReqId: ((prefix: string) => string) | null = null;

  static override defaultConfig(): Record<string, any> {
    return new WecomConfig() as any;
  }

  constructor(config: Partial<WecomConfig> & Record<string, any> = {}, bus?: any) {
    const normalized = config instanceof WecomConfig ? config : new WecomConfig(config);
    super("wecom", normalized, bus);
    this.config = normalized;
  }

  override async start(): Promise<void> {
    if (!this.config.botId || !this.config.secret) {
      this.lastError = "WeCom requires Bot ID and Secret.";
      return;
    }
    this.lastError = null;
    if (!this.client) this.client = await this.createDefaultClient();
    this.client.connect();
  }

  override async stop(): Promise<void> {
    this.running = false;
    this.client?.removeAllListeners?.();
    await this.client?.disconnect?.();
    this.client = null;
    this.chatFrames = {};
    this.streams.clear();
  }

  async createDefaultClient(): Promise<any> {
    const mod = await import("@wecom/aibot-node-sdk");
    const Client = (mod as any).WSClient ?? (mod as any).default;
    const client = new Client({ botId: this.config.botId, secret: this.config.secret });
    const bind = (event: string, handler: (frame: any) => Promise<void>) => {
      client.on?.(event, (frame: any) => {
        void handler.call(this, frame);
      });
    };
    bind("authenticated", this.onAuthenticated);
    bind("disconnected", this.onDisconnected);
    bind("error", this.onError);
    bind("message.text", this.onTextMessage);
    bind("message.image", this.onImageMessage);
    bind("message.voice", this.onVoiceMessage);
    bind("message.file", this.onFileMessage);
    bind("message.mixed", this.onMixedMessage);
    bind("event.enter_chat", this.onEnterChat);
    return client;
  }

  async onAuthenticated(): Promise<void> {
    this.running = true;
    this.lastError = null;
  }
  async onDisconnected(): Promise<void> {
    this.running = false;
    this.lastError = "WeCom disconnected. Check the network and whether this bot is connected elsewhere.";
  }
  async onError(): Promise<void> {
    this.lastError = "WeCom connection failed. Check the network, Bot ID and Secret.";
  }

  async onTextMessage(frame: any): Promise<void> {
    return this.processMessage(frame, "text");
  }
  async onImageMessage(frame: any): Promise<void> {
    return this.processMessage(frame, "image");
  }
  async onVoiceMessage(frame: any): Promise<void> {
    return this.processMessage(frame, "voice");
  }
  async onFileMessage(frame: any): Promise<void> {
    return this.processMessage(frame, "file");
  }
  async onMixedMessage(frame: any): Promise<void> {
    return this.processMessage(frame, "mixed");
  }

  async onEnterChat(frame: any): Promise<void> {
    try {
      const body = frame?.body ?? frame ?? {};
      if (!this.isAllowed(String(body.from?.userid ?? ""))) return;
      if (this.config.welcomeMessage) {
        await this.replyWelcome(frame, { msgtype: "text", text: { content: this.config.welcomeMessage } });
      }
    } catch {
      // best effort welcome
    }
  }

  async processMessage(frame: any, msgType: string): Promise<void> {
    try {
      const body = frame?.body ?? (typeof frame === "object" ? frame.body ?? frame : {});
      if (!body || typeof body !== "object") return;
      const msgId = String(body.msgid || frame.headers?.req_id || "");
      const fromInfo = body.from ?? {};
      const senderId = typeof fromInfo === "object" ? String(fromInfo.userid ?? "unknown") : "unknown";
      if (!this.isAllowed(senderId)) return;
      if (!msgId || this.processedMessageIds.has(msgId)) return;
      this.processedMessageIds.set(msgId, null);
      while (this.processedMessageIds.size > 1000) {
        const first = this.processedMessageIds.keys().next().value;
        if (first === undefined) break;
        this.processedMessageIds.delete(first);
      }

      const isDm = body.chattype !== "group" && body.chattype !== 2;
      const chatType = isDm ? "single" : "group";
      const chatId = String(isDm ? senderId : body.chatid || senderId);
      const contentParts: string[] = [];
      const mediaPaths: string[] = [];

      if (msgType === "text") {
        const text = body.text?.content ?? "";
        if (text) contentParts.push(String(text));
      } else if (msgType === "image") {
        const filePath = await this.downloadAndSaveMedia(body.image?.url ?? "", body.image?.aeskey ?? "", "image");
        if (filePath) {
          contentParts.push(`[image: ${path.basename(filePath)}]`);
          mediaPaths.push(filePath);
        } else {
          contentParts.push("[image: download failed]");
        }
      } else if (msgType === "voice") {
        const text = body.voice?.content ?? "";
        contentParts.push(text ? `[voice] ${text}` : "[voice]");
      } else if (msgType === "file") {
        const fileName = body.file?.name || null;
        const filePath = await this.downloadAndSaveMedia(body.file?.url ?? "", body.file?.aeskey ?? "", "file", fileName);
        if (filePath) {
          contentParts.push(`[file: ${path.basename(filePath)}]`);
          mediaPaths.push(filePath);
        } else {
          contentParts.push(`[file: ${fileName || "unknown"}: download failed]`);
        }
      } else if (msgType === "mixed") {
        for (const item of body.mixed?.msg_item ?? []) {
          const itemType = item.msgtype ?? "";
          if (itemType === "text") {
            const text = item.text?.content ?? "";
            if (text) contentParts.push(String(text));
          } else if (itemType === "image") {
            const filePath = await this.downloadAndSaveMedia(item.image?.url ?? "", item.image?.aeskey ?? "", "image");
            if (filePath) {
              contentParts.push(`[image: ${path.basename(filePath)}]`);
              mediaPaths.push(filePath);
            }
          } else {
            contentParts.push(MSG_TYPE_MAP[itemType] ?? `[${itemType}]`);
          }
        }
      } else {
        contentParts.push(MSG_TYPE_MAP[msgType] ?? `[${msgType}]`);
      }

      const content = contentParts.join("\n");
      if (!content) return;
      this.chatFrames[chatId] = frame;
      await this.handleMessage({
        senderId,
        chatId,
        content,
        media: mediaPaths,
        isDm,
        metadata: {
          messageId: msgId, msgType, chatType,
          wecomReqId: frame.headers?.req_id,
          wecomCallbackAt: Date.now(),
        },
      });
    } catch {
      // Message processing should not crash the websocket receive loop.
    }
  }

  async downloadAndSaveMedia(fileUrl: string, aesKey: string, mediaType: string, filename?: string | null): Promise<string | null> {
    try {
      if (!this.client || !fileUrl || !aesKey) return null;
      const { buffer: data, filename: sdkName } = await this.client.downloadFile(fileUrl, aesKey);
      if (!data) return null;
      const buf = Buffer.from(data);
      if (buf.length > WECOM_UPLOAD_MAX_BYTES) return null;
      const mediaDir = getMediaDir("wecom");
      fs.mkdirSync(mediaDir, { recursive: true });
      const finalName = sanitizeFilename(filename || sdkName || `${mediaType}-${Math.abs(hashString(fileUrl))}`);
      if (!finalName) return null;
      const destDir = path.join(mediaDir, crypto.randomUUID());
      await fsp.mkdir(destDir, { recursive: true });
      const dest = path.join(destDir, finalName);
      await fsp.writeFile(dest, buf);
      return dest;
    } catch {
      return null;
    }
  }

  nextReqId(prefix: string): string {
    return this.generateReqId?.(prefix) ?? `${prefix}-${crypto.randomUUID()}`;
  }

  async uploadMediaWs(client: any, filePath: string): Promise<[string | null, string | null]> {
    try {
      const fileSize = fs.statSync(filePath).size;
      if (fileSize > WECOM_UPLOAD_MAX_BYTES) throw new Error("File too large");
      const data = await fsp.readFile(filePath);
      const filename = path.basename(filePath);
      const mediaType = guessWecomMediaType(filename);
      const result = await client.uploadMedia(data, { type: mediaType, filename });
      return result.media_id ? [result.media_id, mediaType] : [null, null];
    } catch {
      return [null, null];
    }
  }

  override async send(msg: OutboundMessage): Promise<void> {
    if (!this.client) return;
    try {
      let content = (msg.content || "").trim();
      const frame = this.replyFrame(msg.chatId, msg.metadata);
      for (const filePath of msg.media ?? []) {
        if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) continue;
        const [mediaId, mediaType] = await this.uploadMediaWs(this.client, filePath);
        if (mediaId && mediaType) {
          const payload = { msgtype: mediaType, [mediaType]: { media_id: mediaId } };
          if (frame) await this.reply(frame, payload);
          else await this.sendMessage(msg.chatId, payload);
        } else {
          content += `\n[file upload failed: ${path.basename(filePath)}]`;
        }
      }
      if (!content) return;
      if (frame) {
        for (const chunk of splitMessage(content, 5000)) {
          await this.replyStream(frame, this.nextReqId("stream"), chunk, true);
        }
      } else {
        await this.sendMessage(msg.chatId, { msgtype: "markdown", markdown: { content } });
      }
    } catch {
      this.lastError = "WeCom could not send the message. Check the connection and attachment limits.";
    }
  }

  override async sendDelta(chatId: string, delta: string, metadata: Record<string, any> = {}): Promise<void> {
    if (!this.client) return;
    const key = `${chatId}:${metadata.streamId ?? metadata.wecomReqId ?? "default"}`;
    const previous = this.streams.get(key);
    const stream = { id: previous?.id ?? this.nextReqId("stream"), text: (previous?.text ?? "") + delta };
    const finish = Boolean(metadata.streamEnd);
    const frame = this.replyFrame(chatId, metadata);
    const chunks = splitMessage(stream.text, 5000);
    if (frame && stream.text) {
      await this.replyStream(frame, stream.id, chunks[0]!, finish);
      if (finish) {
        for (const chunk of chunks.slice(1)) await this.replyStream(frame, this.nextReqId("stream"), chunk, true);
      }
    } else if (finish && stream.text) {
      await this.send(new OutboundMessage({ channel: this.name, chatId, content: stream.text, metadata }));
    }
    if (finish) this.streams.delete(key);
    else this.streams.set(key, stream);
  }

  private replyFrame(chatId: string, metadata: Record<string, any> = {}): any {
    // Bind replies to the originating turn even when a newer message has arrived in the same chat.
    if (metadata.wecomReqId) {
      if (Date.now() - Number(metadata.wecomCallbackAt) > 24 * 3600_000) return undefined;
      return { headers: { req_id: metadata.wecomReqId } };
    }
    return this.chatFrames[chatId];
  }

  private async reply(frame: any, payload: Record<string, any>): Promise<void> {
    await (this.client?.reply?.(frame, payload));
  }

  private async replyStream(frame: any, reqId: string, content: string, finish: boolean): Promise<void> {
    await this.client.replyStream(frame, reqId, content, finish);
  }

  private async replyWelcome(frame: any, payload: Record<string, any>): Promise<void> {
    await (this.client?.replyWelcome?.(frame, payload) ?? this.client?.reply_welcome?.(frame, payload));
  }

  private async sendMessage(chatId: string, payload: Record<string, any>): Promise<void> {
    await (this.client?.sendMessage?.(chatId, payload) ?? this.client?.send_message?.(chatId, payload));
  }
}

function hashString(value: string): number {
  let hash = 0;
  for (const char of value) hash = (hash * 31 + char.charCodeAt(0)) | 0;
  return hash;
}
