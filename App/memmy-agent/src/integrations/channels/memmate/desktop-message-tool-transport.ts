import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';
import { zipSingleFile } from './desktop-message-tool-format.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import path from 'node:path';
import type { ImOutboundMessage } from './dingtalk-connector.js';
export type DeliveryGuard = {
    assertCurrent(): void;
    signal?: AbortSignal;
    authorizeNetwork?(url: string): Promise<void>;
};
const delivery = new AsyncLocalStorage<DeliveryGuard>();
export function withMessageDelivery<T>(guard: DeliveryGuard, run: () => Promise<T>): Promise<T> {
    return delivery.run(guard, async () => {
        checkMessageDelivery();
        const result = await run();
        checkMessageDelivery();
        return result;
    });
}
export function checkMessageDelivery() {
    const guard = delivery.getStore();
    guard?.assertCurrent();
    if (guard?.signal?.aborted)
        throw Error('Message delivery cancelled');
}
const productionFetches = new WeakSet<typeof fetch>();
export async function authorizeMessageNetwork(url: string): Promise<void> {
    checkMessageDelivery();
    const permissionUrl = new URL(url);
    permissionUrl.username = '';
    permissionUrl.password = '';
    if (permissionUrl.hostname === 'api.telegram.org')
        permissionUrl.pathname = permissionUrl.pathname.replace(/^\/bot[^/]+\//, '/bot[credential]/');
    for (const key of permissionUrl.searchParams.keys())
        if (/token|secret|aeskey|encrypted_query_param|filekey/i.test(key))
            permissionUrl.searchParams.set(key, '[credential]');
    await delivery.getStore()?.authorizeNetwork?.(permissionUrl.href);
    checkMessageDelivery();
}
export function guardedMessageFetch(fetcher: typeof fetch, pinPublicMedia = false): typeof fetch {
    const wrapped: typeof fetch = async (input, init) => {
        checkMessageDelivery();
        await authorizeMessageNetwork(String(input instanceof Request ? input.url : input));
        const signal = delivery.getStore()?.signal;
        const response = await fetcher(input, {
            ...init, ...(signal ? {
                signal: init?.signal ? AbortSignal.any([signal, init.signal]) : signal
            } : {})
        });
        checkMessageDelivery();
        return response;
    };
    if (pinPublicMedia)
        productionFetches.add(wrapped);
    return wrapped;
}
async function publicMediaFetch(url: URL, fetcher: typeof fetch): Promise<Response> {
    if (!productionFetches.has(fetcher))
        return fetcher(url, {
            redirect: 'error'
        });
    await authorizeMessageNetwork(url.href);
    const address = (await publicAddresses(url.hostname))[0]!;
    checkMessageDelivery();
    return new Promise((resolve, reject) => {
        const request = (url.protocol === 'https:' ? httpsRequest : httpRequest)(url, {
            method: 'GET', signal: delivery.getStore()?.signal, lookup: ((_host: any, _options: any, callback: any) => _options?.all ? callback(null, [address]) : callback(null, address.address, address.family)) as any
        }, response => {
            try {
                checkMessageDelivery();
                const status = response.statusCode ?? 500;
                if (status >= 300 && status < 400)
                    throw Error('Remote media redirects require a new authorized URL');
                const headers = new Headers();
                for (const [key, value] of Object.entries(response.headers))
                    if (value)
                        headers.set(key, Array.isArray(value) ? value.join(', ') : value);
                resolve(new Response(Readable.toWeb(response) as ReadableStream<Uint8Array>, {
                    status, headers
                }));
            }
            catch (error) {
                response.destroy();
                reject(error);
            }
        });
        request.on('error', reject);
        request.setTimeout(30000, () => request.destroy(Error('Media download timed out')));
        request.end();
    });
}
function publicAddress(address: string): boolean {
    if (address.includes(':'))
        return /^2[0-9a-f]{3}:/i.test(address) && !/^2001:(db8|0):/i.test(address);
    const a = address.split('.').map(Number);
    if (a.length !== 4 || a.some(v => !Number.isInteger(v) || v < 0 || v > 255))
        return false;
    return !(a[0] === 0 || a[0] === 10 || a[0] === 127 || a[0]! >= 224 || a[0] === 169 && a[1] === 254 || a[0] === 172 && a[1]! >= 16 && a[1]! <= 31 || a[0] === 192 && a[1] === 168 || a[0] === 100 && a[1]! >= 64 && a[1]! <= 127 || a[0] === 192 && a[1] === 0 || a[0] === 198 && (a[1] === 18 || a[1] === 19 || a[1] === 51) || a[0] === 203 && a[1] === 0);
}
async function publicAddresses(host: string) {
    const addresses = await lookup(host.replace(/^\[|\]$/g, ''), {
        all: true
    });
    if (!addresses.length || addresses.some(({ address }) => !publicAddress(address)))
        throw Error('Media URL resolves to a private or reserved address');
    return addresses;
}
const LIMIT = 100 * 1024 * 1024;
type Media = {
    data: Buffer;
    name: string;
    mime: string;
    ext: string;
};
const mimes: Record<string, string> = {
    '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.pdf': 'application/pdf', '.html': 'text/html', '.txt': 'text/plain', '.csv': 'text/csv', '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', '.mp4': 'video/mp4', '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg', '.opus': 'audio/opus', '.wav': 'audio/wav', '.zip': 'application/zip'
};
const remote = (value: string) => /^https?:\/\//i.test(value);
/** Original remote-media SSRF boundary; credentials/redirects are never forwarded. */
export async function validateMediaUrl(value: string): Promise<URL> {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password)
        throw Error('Invalid media URL');
    await publicAddresses(url.hostname);
    checkMessageDelivery();
    return url;
}
export async function readMessageMedia(item: NonNullable<ImOutboundMessage['media']>[number], fetcher: typeof fetch): Promise<Media> {
    checkMessageDelivery();
    let data: Buffer;
    let mime = item.type;
    let name = item.name;
    if (remote(item.url)) {
        const url = await validateMediaUrl(item.url);
        name ??= path.basename(url.pathname) || 'attachment';
        const response = await publicMediaFetch(url, fetcher);
        checkMessageDelivery();
        if (!response.ok)
            throw Error(`Media download failed (${response.status})`);
        if (Number(response.headers.get('content-length')) > LIMIT)
            throw Error('Media exceeds 100 MB');
        const reader = response.body?.getReader();
        if (!reader)
            throw Error('Media response has no body');
        const chunks: Uint8Array[] = [];
        let total = 0;
        try {
            while (true) {
                const chunk = await reader.read();
                checkMessageDelivery();
                if (chunk.done)
                    break;
                total += chunk.value.byteLength;
                if (total > LIMIT)
                    throw Error('Media exceeds 100 MB');
                chunks.push(chunk.value);
            }
        }
        finally {
            await reader.cancel().catch(() => undefined);
        }
        data = Buffer.concat(chunks);
        mime ??= response.headers.get('content-type')?.split(';')[0];
    }
    else {
        name ??= path.basename(item.url);
        const file = await open(item.url, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
        try {
            const info = await file.stat();
            checkMessageDelivery();
            if (!info.isFile() || info.size > LIMIT)
                throw Error('Media must be a regular file no larger than 100 MB');
            const chunks: Buffer[] = [];
            let total = 0;
            while (true) {
                const chunk = Buffer.alloc(Math.min(1024 * 1024, LIMIT + 1 - total));
                const { bytesRead } = await file.read(chunk);
                checkMessageDelivery();
                if (!bytesRead)
                    break;
                total += bytesRead;
                if (total > LIMIT)
                    throw Error('Media exceeds 100 MB');
                chunks.push(chunk.subarray(0, bytesRead));
            }
            data = Buffer.concat(chunks);
        }
        finally {
            await file.close();
        }
    }
    name = path.basename(name || 'attachment').replace(/[\r\n\0]/g, '_');
    const ext = path.extname(name).toLowerCase();
    return {
        data, name, ext, mime: mime || mimes[ext] || 'application/octet-stream'
    };
}
function blob(media: Media) {
    return new Blob([new Uint8Array(media.data)], {
        type: media.mime
    });
}
export async function messageResponse(response: Response, label: string): Promise<any> {
    checkMessageDelivery();
    if (!response.ok)
        throw Error(`${label} failed (${response.status})`);
    const body = await response.json() as any;
    checkMessageDelivery();
    if (body.ok === false || [body.code, body.errcode, body.ret].some(v => v !== undefined && v !== null && v !== 0 && v !== '0'))
        throw Error(`${label} failed: ${body.description ?? body.msg ?? body.errmsg ?? body.message ?? 'provider rejected delivery'}`);
    return body;
}
function buttonText(buttons?: string[][]) {
    return buttons?.map(row => row.map(label => `[${label}]`).join(' ')).join('\n') || '';
}
export async function sendDingTalkMessage(m: ImOutboundMessage, clientId: string, getToken: () => Promise<string>, fetcher: typeof fetch) {
    const token = await getToken();
    checkMessageDelivery();
    const group = m.chatId.startsWith('group:');
    const send = async (msgKey: string, msgParam: object) => {
        const body = {
            robotCode: clientId, ...(group ? {
                openConversationId: m.chatId.slice(6)
            } : {
                userIds: [m.chatId]
            }), msgKey, msgParam: JSON.stringify(msgParam)
        };
        await messageResponse(await fetcher(`https://api.dingtalk.com/v1.0/robot/${group ? 'groupMessages/send' : 'oToMessages/batchSend'}`, {
            method: 'POST', headers: {
                'content-type': 'application/json', 'x-acs-dingtalk-access-token': token
            }, body: JSON.stringify(body)
        }), 'DingTalk message');
    };
    const text = [m.text, buttonText(m.buttons)].filter(Boolean).join('\n\n');
    if (text)
        await send('sampleMarkdown', {
            title: 'MemMate Reply', text
        });
    for (const item of m.media ?? []) {
        let media = await readMessageMedia(item, fetcher);
        if (media.ext === '.html' || media.ext === '.htm' || media.mime === 'text/html') {
            media = {
                ...media, data: zipSingleFile(media.name, media.data), name: `${path.basename(media.name, media.ext)}.zip`, mime: 'application/zip', ext: '.zip'
            };
        }
        const image = media.mime.startsWith('image/');
        const form = new FormData();
        form.set('media', blob(media), media.name);
        const uploaded = await messageResponse(await fetcher(`https://oapi.dingtalk.com/media/upload?access_token=${encodeURIComponent(token)}&type=${image ? 'image' : 'file'}`, {
            method: 'POST', body: form
        }), 'DingTalk attachment upload');
        const id = uploaded.media_id ?? uploaded.mediaId ?? uploaded.result?.media_id;
        if (!id)
            throw Error('DingTalk upload returned no media ID');
        await send(image ? 'sampleImageMsg' : 'sampleFile', image ? {
            photoURL: id
        } : {
            mediaId: id, fileName: media.name, fileType: media.ext.slice(1) || 'bin'
        });
    }
}
