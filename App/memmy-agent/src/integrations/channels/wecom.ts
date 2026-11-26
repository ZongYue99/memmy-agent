import { randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { OutboundMessage, type MessageBus } from "../../core/runtime-messages/index.js";
import { getDataDir, getMediaDir } from "../../config/paths.js";
import { BaseChannel } from "./base.js";
import { WecomConnector, WecomReplyWriteError, type WecomConnectorOptions, type WecomInboundHandoff } from "./memmate-delivery/wecom-connector.js";
import { guardedMessageFetch, withMessageDelivery } from "./memmate-delivery/desktop-message-tool-transport.js";
import { outboundMessage } from "./memmate-delivery/runtime-adapter.js";
import { WecomDeliveryStore } from "./memmate-delivery/wecom-delivery-store.js";
import type { ImInboundMessage, ImOutboundMessage } from "./memmate-delivery/im-gateway.js";
import type { InboundMedia } from "./memmate-delivery/im-inbound-media.js";

export const WECOM_AVAILABLE = true;
const WECOM_REPLY_WRITE_RETRY_DELAYS = [250, 1000, 3000];

export class WecomConfig {
  enabled = false;
  streaming = true;
  botId = "";
  secret = "";
  allowFrom: string[] = [];
  welcomeMessage = "";
  constructor(init: Partial<WecomConfig> = {}) { Object.assign(this, init); }
}

/** Runtime adaptation only; the WebSocket protocol and receipt state machine are MemMate's. */
export class WecomChannel extends BaseChannel {
  override name = "wecom";
  override displayName = "WeCom";
  declare config: WecomConfig;
  private connector?: WecomConnector;
  private store?: WecomDeliveryStore;
  private generation = 0;
  private readonly snapshots = new Map<string, string>();
  private readonly pending = new Map<string, ImOutboundMessage>();
  private readonly sending = new Map<string, Promise<void>>();
  private readonly retries = new Map<string, { attempts: number; timer?: NodeJS.Timeout }>();

  static override defaultConfig(): Record<string, any> { return new WecomConfig(); }
  constructor(config: Partial<WecomConfig> = {}, bus?: MessageBus,
    private readonly options: { createWebSocket?: WecomConnectorOptions["createWebSocket"]; dataDir?: string } = {}) {
    super("wecom", new WecomConfig(config), bus);
  }
  override async start(): Promise<void> {
    if (!this.config.botId || !this.config.secret) throw Error("WeCom requires Bot ID and Secret.");
    const generation = ++this.generation;
    this.store = new WecomDeliveryStore(this.options.dataDir ?? getDataDir(), this.config.botId);
    for (const { key, message } of this.store.listPending()) this.pending.set(key, message);
    const connector = new WecomConnector({ botId: this.config.botId, botSecret: this.config.secret },
      (message, media, handoff) => this.receive(message, media, handoff), guardedMessageFetch(fetch, true), {
        createWebSocket: this.options.createWebSocket,
        replyStore: this.store,
        onStatus: (status, error) => {
          if (generation !== this.generation) return;
          this.running = status === "connected";
          this.lastError = error ?? null;
          if (this.running) this.resume();
        },
        onStreamError: error => { if (generation === this.generation) this.report(error); },
        onReplyReady: target => {
          if (generation !== this.generation) return;
          this.resume("turnKey" in target ? target.turnKey : undefined,
            "requestId" in target ? target.requestId : undefined);
        },
      });
    this.connector = connector;
    try { await connector.start(); }
    catch (error) { this.report(error); await connector.stop(); throw error; }
  }
  override async stop(): Promise<void> {
    ++this.generation; this.running = false;
    for (const retry of this.retries.values()) if (retry.timer) clearTimeout(retry.timer);
    this.retries.clear(); this.snapshots.clear(); this.pending.clear(); this.sending.clear();
    const connector = this.connector; this.connector = undefined;
    await connector?.stop();
  }
  private report(error: unknown): void { this.lastError = error instanceof Error ? error.message : String(error); }
  private key(message: OutboundMessage): string {
    return JSON.stringify([message.chatId, message.metadata?.streamId ?? message.metadata?.turnId ?? message.metadata?.wecomReqId ?? message.metadata?.message_id ?? randomUUID()]);
  }
  override async send(message: OutboundMessage): Promise<void> {
    const outbound = outboundMessage(message);
    if (message.metadata?.agentProgress || !(message.metadata?.wecomReqId || message.metadata?.message_id || message.metadata?.turnId)) {
      const connector = this.connector;
      if (!connector) throw Error("WeCom is not connected.");
      await withMessageDelivery({ assertCurrent: () => {
        if (connector !== this.connector) throw Error("Message connector changed");
      } }, () => connector.send(outbound));
      return;
    }
    await this.deliver(this.key(message), outbound);
  }
  override async sendDelta(chatId: string, delta: string, metadata: Record<string, any> = {}): Promise<void> {
    const message = new OutboundMessage({ channel: this.name, chatId, content: delta, metadata });
    const key = this.key(message);
    const text = (this.snapshots.get(key) ?? "") + delta;
    this.snapshots.set(key, text);
    const outbound = { ...outboundMessage(message), text };
    if (metadata.streamEnd) {
      await this.deliver(key, outbound);
      this.snapshots.delete(key);
    } else {
      const connector = this.connector;
      if (!connector) throw Error("WeCom is not connected.");
      await withMessageDelivery({ assertCurrent: () => {
        if (connector !== this.connector) throw Error("Message connector changed");
      } }, () => connector.stream(outbound, key, false));
    }
  }
  private deliver(key: string, message: ImOutboundMessage): Promise<void> {
    const inFlight = this.sending.get(key);
    if (inFlight) return inFlight;
    this.pending.set(key, message);
    const generation = this.generation;
    const run = async () => {
      try {
        const connector = this.connector;
        const store = this.store;
        if (!connector || !store) throw Error("WeCom is not connected.");
        try { store.savePending(key, message); } catch (error) { throw new WecomReplyWriteError(error); }
        await withMessageDelivery({ assertCurrent: () => {
          if (generation !== this.generation || connector !== this.connector) throw Error("Message connector changed");
        } }, () => connector.stream(message, key, true));
        store.removePending(key);
        this.pending.delete(key);
        this.lastError = null;
        const retry = this.retries.get(key);
        if (retry?.timer) clearTimeout(retry.timer);
        this.retries.delete(key);
      } catch (error) {
        if (generation === this.generation) {
          this.report(error);
          if (error instanceof WecomReplyWriteError) this.retryWrite(key, generation);
        }
        throw error;
      }
    };
    const promise = run().finally(() => { if (this.sending.get(key) === promise) this.sending.delete(key); });
    this.sending.set(key, promise);
    return promise;
  }
  private retryWrite(key: string, generation: number): void {
    const retry = this.retries.get(key) ?? { attempts: 0 };
    const delay = WECOM_REPLY_WRITE_RETRY_DELAYS[retry.attempts];
    if (retry.timer || delay === undefined) return;
    retry.attempts += 1;
    retry.timer = setTimeout(() => {
      retry.timer = undefined;
      if (generation === this.generation) this.resume(key);
    }, delay);
    retry.timer.unref?.();
    this.retries.set(key, retry);
  }
  private resume(key?: string, requestId?: string): void {
    for (const [pendingKey, message] of this.pending) {
      if (key && pendingKey !== key) continue;
      if (requestId && message.metadata?.wecomReqId !== requestId) continue;
      void this.deliver(pendingKey, message).catch(() => {});
    }
  }
  private async receive(message: ImInboundMessage, resolveMedia: (() => Promise<InboundMedia[]>) | undefined, handoff: WecomInboundHandoff): Promise<void> {
    if (!handoff.isCurrent() || !this.isAllowed(message.senderId ?? "")) return;
    const media: string[] = [];
    for (const item of await resolveMedia?.() ?? []) {
      if (!handoff.isCurrent()) return;
      const filename = path.basename(item.name ?? "attachment").replace(/[\\/\0\r\n]/g, "_");
      const target = path.join(getMediaDir(this.name), `${randomUUID()}-${filename}`);
      await writeFile(target, Buffer.from(item.url.slice(item.url.indexOf(",") + 1), "base64"), { mode: 0o600 });
      media.push(target);
    }
    if (!handoff.isCurrent()) return;
    await this.handleMessage({ senderId: message.senderId, chatId: message.chatId, content: message.text, media,
      metadata: { ...message.metadata, message_id: message.messageId }, isDm: message.metadata?.chatType !== "group" });
    handoff.commit();
  }
}
