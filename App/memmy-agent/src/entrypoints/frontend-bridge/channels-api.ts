import { OfficeIntegrationStartOptionsSchema } from "@memmy/local-api-contracts";
import { WecomRegistration } from "../../integrations/channels/wecom-registration.js";
import { DingtalkRegistration } from "../../integrations/channels/dingtalk-registration.js";
import { officeRuntime, refreshOfficeInstructions } from "../../integrations/office/runtime.js";
import { ChannelManager } from "../../integrations/channels/manager.js";
import { loadConfig } from "../../config/loader.js";
import {
  pollFeishuRegistration,
  startFeishuRegistration,
} from "../../integrations/channels/feishu-registration.js";

/** Definition for imessage enabled. */
const IMESSAGE_ENABLED = process.platform === "darwin";

type ChannelStatus =
  | "disabled"
  | "pendingQr"
  | "starting"
  | "connected"
  | "restarting"
  | "expired"
  | "error"
  | "unsupported";
type ChannelDefinition = {
  id: "wechat" | "feishu" | "dingtalk" | "telegram" | "discord" | "imessage" | "wecom";
  runtimeChannel: "weixin" | "feishu" | "dingtalk" | "telegram" | "discord" | "imessage" | "wecom";
  name: string;
  authKind: "qrCode" | "form" | "disabled" | "local";
  enabled: boolean;
  capabilities: string[];
  fields: Array<{ key: string; label: string; kind: "text" | "secret"; required: boolean }>;
};

export interface ChannelAdminOptions {
  /**
   * Read the latest runtime channel configuration.
   */
  loadChannelSection?: (runtimeChannel: string) => Record<string, any> | null;
}

export interface ChannelAdminApi {
  wecomLogin(action: "start" | "poll" | "cancel", token?: string): Promise<Record<string, any>>;
  dingtalkLogin(action: "start" | "poll" | "cancel", token?: string): Promise<Record<string, any>>;
  dingtalkOffice(action: "state" | "start" | "cancel" | "disable", options?: unknown): Promise<import("@memmy/local-api-contracts").OfficeIntegrationState>;
  definitions(): { channels: ChannelDefinition[] };
  status(): { connections: Array<Record<string, any>> };
  configure(runtimeChannel: string): Promise<{ status: ChannelStatus; running: boolean }>;
  stop(runtimeChannel: string): Promise<{ status: ChannelStatus; running: boolean }>;
  startWeixinLogin(): Promise<Record<string, any>>;
  pollWeixinLogin(pollToken: string): Promise<Record<string, any>>;
  startFeishuLogin(): Promise<Record<string, any>>;
  pollFeishuLogin(pollToken: string): Promise<Record<string, any>>;
}

const CHANNEL_DEFINITIONS: ChannelDefinition[] = [
  {
    id: "wechat",
    runtimeChannel: "weixin",
    name: "WeChat",
    authKind: "qrCode",
    enabled: true,
    capabilities: ["receiveText", "sendText", "receiveMedia", "sendMedia"],
    fields: [],
  },
  {
    id: "feishu",
    runtimeChannel: "feishu",
    name: "Feishu",
    authKind: "form",
    enabled: true,
    capabilities: ["receiveText", "sendText", "streaming"],
    fields: [
      { key: "appId", label: "App ID", kind: "text", required: true },
      { key: "appSecret", label: "App Secret", kind: "secret", required: true },
    ],
  },
  {
    id: "dingtalk",
    runtimeChannel: "dingtalk",
    name: "DingTalk",
    authKind: "qrCode",
    enabled: true,
    capabilities: ["receiveText", "sendText", "receiveMedia", "sendMedia"],
    fields: [
      { key: "clientId", label: "Client ID", kind: "text", required: true },
      { key: "clientSecret", label: "Client Secret", kind: "secret", required: true },
    ],
  },
  {
    id: "wecom",
    runtimeChannel: "wecom",
    name: "WeCom",
    authKind: "qrCode",
    enabled: true,
    capabilities: ["receiveText", "sendText", "receiveMedia", "sendMedia", "streaming"],
    fields: [
      { key: "botId", label: "Bot ID", kind: "text", required: true },
      { key: "secret", label: "Secret", kind: "secret", required: true }
    ]
  },
  {
    id: "telegram",
    runtimeChannel: "telegram",
    name: "Telegram",
    authKind: "form",
    enabled: true,
    capabilities: ["receiveText", "sendText", "receiveMedia", "sendMedia", "streaming"],
    fields: [{ key: "token", label: "Bot Token", kind: "secret", required: true }],
  },
  {
    id: "discord",
    runtimeChannel: "discord",
    name: "Discord",
    authKind: "disabled",
    enabled: false,
    capabilities: [],
    fields: [],
  },
  {
    id: "imessage",
    runtimeChannel: "imessage",
    name: "iMessage",
    authKind: "local",
    enabled: IMESSAGE_ENABLED,
    capabilities: ["receiveText", "sendText"],
    fields: [],
  },
];

/**
 * Create the memmy-agent channel admin API.
 *
 * @param manager Current gateway ChannelManager.
 * @param options Config read functions injectable by tests or runtime.
 * @returns Channel admin API.
 */
export function createChannelAdmin(
  manager: ChannelManager,
  options: ChannelAdminOptions = {},
): ChannelAdminApi {
  const registrations = {
    dingtalk: new DingtalkRegistration(fetch, process.env.MEMMY_DINGTALK_REGISTRATION_SOURCE),
    wecom: new WecomRegistration(fetch),
  };
  const owners: Partial<Record<keyof typeof registrations, string>> = {};
  const accountId = () => String(loadConfig().app.userId || "local-user");
  const loadChannelSection = options.loadChannelSection ?? loadRuntimeChannelSection;
  const login = async (provider: keyof typeof registrations, action: "start" | "poll" | "cancel", token?: string) => {
    const registration = registrations[provider];
    if (action === "cancel") { delete owners[provider]; registration.cancel(); return { status: "expired" as const }; }
    const owner = accountId();
    if (action === "start") owners[provider] = owner;
    if (owners[provider] !== owner) { registration.cancel(); return { status: "expired" as const }; }
    const result = action === "start" ? await registration.start() : await registration.poll(token ?? "");
    return owners[provider] === owner && accountId() === owner ? result : { status: "expired" as const };
  };

  return {
    dingtalkLogin: (action, token) => login("dingtalk", action, token),
    async wecomLogin(action, token) {
      const result = await login("wecom", action, token);
      const credentials = "credentials" in result ? result.credentials : undefined;
      return { ...result, credentials: credentials && "botId" in credentials
        ? { botId: credentials.botId, secret: credentials.botSecret } : undefined };
    },
    async dingtalkOffice(action, options) {
      const office = officeRuntime();
      const state = action === "state" ? await office.getState("dingtalk")
        : action === "start" ? await office.start("dingtalk", OfficeIntegrationStartOptionsSchema.parse(options ?? {}))
        : await office[action]("dingtalk");
      await refreshOfficeInstructions();
      return state;
    },
    definitions() {
      return {
        channels: CHANNEL_DEFINITIONS.map((definition) => ({
          ...definition,
          fields: [...definition.fields],
        })),
      };
    },

    status() {
      const runtimeStatus = manager.getStatus();
      const connections = CHANNEL_DEFINITIONS.flatMap((definition) => {
        const section = manager.channelSection(definition.runtimeChannel);
        const status = runtimeStatus[definition.runtimeChannel];
        if (!section?.enabled && !status?.enabled && !status?.running) return [];

        return [
          {
            id: `channel-${definition.id}-local`,
            provider: definition.id,
            runtimeChannel: definition.runtimeChannel,
            status: deriveProductStatus(section, status),
            running: Boolean(status?.running),
            displayName: definition.name,
            lastError: status?.lastError ?? null,
            updatedAt: new Date().toISOString(),
          },
        ];
      });
      return { connections };
    },

    async configure(runtimeChannel) {
      const section = loadChannelSection(runtimeChannel);
      if (!section || !section.enabled) {
        manager.setChannelSection(runtimeChannel, { ...section, enabled: false });
        await manager.stopChannelByName(runtimeChannel);
        return { status: "disabled", running: false };
      }
      const result = await manager.configureChannel(runtimeChannel, section);
      return { status: result.running ? "connected" : "starting", running: result.running };
    },

    async stop(runtimeChannel) {
      if (runtimeChannel === "dingtalk" || runtimeChannel === "wecom") {
        delete owners[runtimeChannel]; registrations[runtimeChannel].cancel();
      }
      // Status reads the manager's config, not the file updated by the desktop.
      manager.setChannelSection(runtimeChannel, { ...manager.channelSection(runtimeChannel), enabled: false });
      await manager.stopChannelByName(runtimeChannel);
      return { status: "disabled", running: false };
    },

    async startWeixinLogin() {
      const channel = await ensureWeixinChannel(manager, loadChannelSection);
      const startLoginSession = (channel as any)?.startLoginSession;
      if (typeof startLoginSession !== "function") {
        throw new Error("Weixin channel does not support UI login sessions");
      }
      return startLoginSession.call(channel, true);
    },

    async pollWeixinLogin(pollToken) {
      const channel = manager.getChannel("weixin");
      if (!channel) {
        throw new Error("Weixin login session is not available");
      }
      const pollLoginSession = (channel as any)?.pollLoginSession;
      if (typeof pollLoginSession !== "function") {
        throw new Error("Weixin login session is not available");
      }
      const result = await pollLoginSession.call(channel, pollToken);
      if (result?.status === "connected" && !channel.isRunning) {
        manager.ensureOutboundDispatchStarted();
        void manager.startChannel("weixin", channel);
      }
      return result;
    },

    async startFeishuLogin() {
      return startFeishuRegistration();
    },

    async pollFeishuLogin(pollToken) {
      return pollFeishuRegistration(pollToken);
    },
  };
}

function deriveProductStatus(section: any, runtimeStatus: any): ChannelStatus {
  if (!section?.enabled) return "disabled";
  // User-actionable errors such as insufficient permissions mean the channel is not truly usable even while the long connection is running, so downgrade to error to avoid false green status.
  if (runtimeStatus?.lastError) return "error";
  if (runtimeStatus?.running) return "connected";
  return "starting";
}

async function ensureWeixinChannel(
  manager: ChannelManager,
  loadChannelSection: (runtimeChannel: string) => Record<string, any> | null,
): Promise<any> {
  const section = loadChannelSection("weixin") ?? { enabled: true };
  return manager.ensureChannelInstance("weixin", { ...section, enabled: true });
}

function loadRuntimeChannelSection(runtimeChannel: string): Record<string, any> | null {
  const config = loadConfig();
  const channels = (config as any)?.channels ?? {};
  const section = channels[runtimeChannel] ?? channels.modelExtra?.[runtimeChannel] ?? null;
  return isRecord(section) ? { ...section } : null;
}

function isRecord(value: unknown): value is Record<string, any> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
