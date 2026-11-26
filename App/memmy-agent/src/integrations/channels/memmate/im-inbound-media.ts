import { checkMessageDelivery, readMessageMedia } from './desktop-message-tool-transport.js';

export type InboundMedia = { url: string; type?: string; name?: string };
const MAX_BYTES = 100 * 1024 * 1024;

/** Provider credentials stay in the connector; the Host only receives portable bytes. */
export function mediaDataUrl(data: Buffer, type = 'application/octet-stream', name?: string): InboundMedia {
  if (data.length > MAX_BYTES) throw Error('IM attachment exceeds 100 MB');
  const mime = /^[\w.+-]+\/[\w.+-]+$/.test(type) ? type : 'application/octet-stream';
  return { url: `data:${mime};base64,${data.toString('base64')}`, type: mime, ...(name ? { name: name.replace(/[\\/\0\r\n]/g, '_') } : {}) };
}
export async function responseMedia(response: Response, type?: string, name?: string): Promise<InboundMedia> {
  if (!response.ok) throw Error(`IM attachment download failed (${response.status})`);
  if (Number(response.headers.get('content-length')) > MAX_BYTES) throw Error('IM attachment exceeds 100 MB');
  const reader = response.body?.getReader();
  if (!reader) throw Error('IM attachment download has no body');
  const chunks: Uint8Array[] = []; let size = 0;
  try {
    for (;;) {
      const part = await reader.read(); checkMessageDelivery();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > MAX_BYTES) throw Error('IM attachment exceeds 100 MB');
      chunks.push(part.value);
    }
  } finally { await reader.cancel().catch(() => undefined); }
  const receivedType = response.headers.get('content-type')?.split(';')[0];
  return mediaDataUrl(Buffer.concat(chunks), receivedType && receivedType !== 'application/octet-stream' ? receivedType : type, name);
}
/** Public attachment URLs use the same DNS/redirect/size boundary as outbound files. */
export async function remoteInboundMedia(item: InboundMedia, fetcher: typeof fetch): Promise<InboundMedia> {
  if (!/^https?:\/\//i.test(item.url)) throw Error('Unsupported remote IM attachment URL');
  const file = await readMessageMedia(item, fetcher);
  return mediaDataUrl(file.data, file.mime, file.name);
}

