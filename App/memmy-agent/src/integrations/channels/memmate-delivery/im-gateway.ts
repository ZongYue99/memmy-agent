export type ChannelProvider = "wechat" | "feishu" | "dingtalk" | "wecom" | "telegram" | "discord" | "imessage";
export type ChannelRuntime = ChannelProvider | "weixin";
export type ChannelStatus = "connected" | "restarting" | "error";

export interface ImInboundMessage {
  provider: ChannelProvider; runtimeChannel: ChannelRuntime; chatId: string; conversationId?: string;
  senderId?: string; senderName?: string; text: string; messageId?: string;
  threadKey?: string; timestamp: string; metadata?: Record<string, unknown>;
  media?: Array<{ url: string; type?: string; name?: string }>; raw?: unknown;
}
export interface ImOutboundMessage {
  buttons?: string[][];
  provider: ChannelProvider; chatId: string; conversationId?: string; text: string;
  replyToMessageId?: string; threadKey?: string; metadata?: Record<string, unknown>;
  media?: Array<{ url: string; type?: string; name?: string }>;
  wecomProactive?: boolean;
}
