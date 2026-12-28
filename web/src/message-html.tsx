import { profileHeader } from './api';
import DOMPurify from 'dompurify';
import { useEffect, useMemo, useState } from 'react';
import type { Email, Part } from './api';
import { download } from './api';

export function MessageHtml({
  owner,
  message,
  html,
}: {
  owner: string;
  message: Email;
  html: string;
}) {
  const [external, setExternal] = useState(false);
  const [images, setImages] = useState<Record<string, string>>({});
  useEffect(() => {
    const controller = new AbortController();
    const urls: string[] = [];
    let active = true;
    function walk(part: Part): Part[] {
      return [part, ...(part.subParts || []).flatMap(walk)];
    }
    const structure = (message as Email & { bodyStructure?: Part }).bodyStructure;
    const parts = [...message.attachments, ...(structure ? walk(structure) : [])];
    void (async () => {
      const loaded: Record<string, string> = {};
      let total = 0;
      for (const part of parts.slice(0, 256)) {
        if (
          !part.cid ||
          loaded[part.cid] ||
          !/^image\/(png|gif|jpeg|webp|avif)$/.test(part.type) ||
          part.size > 1024 * 1024
        )
          continue;
        total += part.size;
        if (total > 8 * 1024 * 1024 || urls.length >= 64) break;
        try {
          const response = await fetch(
            download(owner, part.blobId, part.name || 'image', part.type),
            {
              headers: profileHeader(),
              signal: controller.signal,
              credentials: 'same-origin',
              redirect: 'error',
            },
          );
          if (!response.ok) continue;
          const data = await response.blob();
          if (!active) break;
          if (data.size > 1024 * 1024) continue;
          const url = URL.createObjectURL(data);
          urls.push(url);
          loaded[part.cid.replace(/^<|>$/g, '')] = url;
        } catch {
          if (!active) break;
        }
      }
      if (active) setImages(loaded);
    })();
    return () => {
      active = false;
      controller.abort();
      for (const url of urls) URL.revokeObjectURL(url);
    };
  }, [owner, message.id]);
  const document = useMemo(() => {
    const fragment =
      DOMPurify.sanitize(html, {
        RETURN_DOM_FRAGMENT: true,
        FORBID_TAGS: [
          'script',
          'iframe',
          'object',
          'embed',
          'form',
          'input',
          'textarea',
          'button',
          'select',
          'meta',
          'link',
          'base',
          'svg',
          'math',
          'audio',
          'video',
          'source',
        ],
        FORBID_ATTR: ['srcset', 'ping', 'autofocus', 'formaction'],
      }) || window.document.createDocumentFragment();
    for (const link of fragment.querySelectorAll('a')) {
      const href = link.getAttribute('href') || '';
      if (!/^(https?:|mailto:)/i.test(href)) link.removeAttribute('href');
      link.setAttribute('target', '_blank');
      link.setAttribute('rel', 'noreferrer noopener');
    }
    for (const image of fragment.querySelectorAll('img')) {
      const source = image.getAttribute('src') || '';
      let local = '';
      if (source.toLowerCase().startsWith('cid:')) {
        try {
          local = images[decodeURIComponent(source.slice(4))] || '';
        } catch {
          /* Invalid CID. */
        }
      }
      if (local) image.setAttribute('src', local);
      else if (
        !/^data:image\/(png|gif|jpeg|webp|avif);base64,/i.test(source) &&
        !(external && /^https:\/\//i.test(source))
      )
        image.removeAttribute('src');
      image.setAttribute('referrerpolicy', 'no-referrer');
    }
    const container = window.document.createElement('div');
    container.append(fragment);
    const csp = `default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data: blob:${external ? ' https:' : ''}; font-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';`;
    return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><meta name="referrer" content="no-referrer"><style>html{color-scheme:light}body{margin:0;padding:16px;font:15px/1.6 system-ui,sans-serif;color:#202b29;background:#fff;overflow-wrap:anywhere}img{max-width:100%;height:auto}table{max-width:100%}a{color:#126b5c}pre{white-space:pre-wrap}</style></head><body>${container.innerHTML}</body></html>`;
  }, [html, external, images]);
  return (
    <div className="html-message">
      <div className="external-content">
        <span>
          {external
            ? 'External images are enabled for this message.'
            : 'External images and tracking content are blocked.'}
        </span>
        <button className="text-button" onClick={() => setExternal(!external)}>
          {external ? 'Block images' : 'Load external images'}
        </button>
      </div>
      <iframe
        title="Message content"
        sandbox="allow-popups allow-popups-to-escape-sandbox"
        referrerPolicy="no-referrer"
        srcDoc={document}
      />
    </div>
  );
}
