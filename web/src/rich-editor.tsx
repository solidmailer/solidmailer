import { textLabel } from './ui';
import DOMPurify from 'dompurify';
import { useEffect, useRef } from 'react';
import { download } from './api';

export function clean(source: string) {
  const fragment = DOMPurify.sanitize(source, {
    RETURN_DOM_FRAGMENT: true,
    ALLOWED_TAGS: [
      'p',
      'div',
      'br',
      'strong',
      'b',
      'i',
      'u',
      'em',
      's',
      'ol',
      'ul',
      'li',
      'a',
      'blockquote',
      'pre',
      'img',
    ],
    ALLOWED_ATTR: ['href', 'alt', 'src'],
    ALLOW_DATA_ATTR: false,
  });
  if (!fragment) return '';
  for (const node of fragment.querySelectorAll('img'))
    if (!/^cid:[a-z0-9._+@-]+$/i.test(node.getAttribute('src') || '')) node.remove();
  for (const a of fragment.querySelectorAll('a'))
    if (
      !/^(https?:\/\/|mailto:)/i.test(a.href) ||
      !a.getAttribute('href')?.match(/^(https?:\/\/|mailto:)/i)
    )
      a.removeAttribute('href');
  const box = document.createElement('div');
  box.append(fragment);
  return box.innerHTML;
}
export function htmlText(value: string) {
  const box = document.createElement('div');
  box.textContent = value;
  return box.innerHTML.replace(/\r?\n/g, '<br>');
}
export function plain(value: string) {
  const box = document.createElement('div');
  box.innerHTML = clean(value);
  for (const node of box.querySelectorAll('br,div,p,li')) node.append('\n');
  return box.textContent || '';
}
interface ImageRef {
  cid?: string | null;
  blobId: string;
  name: string;
  type: string;
}
export function RichEditor({
  owner,
  value,
  changed,
  images,
  disabled,
  inline,
}: {
  owner: string;
  value: string;
  changed: (html: string, body: string) => void;
  images: ImageRef[];
  disabled: boolean;
  inline: (file: File) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const last = useRef<string | null>(null);
  useEffect(() => {
    const el = ref.current!;
    if (last.current !== value) {
      el.innerHTML = clean(value);
      last.current = value;
    }
    for (const node of el.querySelectorAll('img')) {
      const cid = node.dataset.cid || node.getAttribute('src')?.replace(/^cid:/, '');
      const part = images.find((i) => i.cid === cid && /^image\/(jpeg|gif|png|webp)$/.test(i.type));
      if (part && cid) {
        node.dataset.cid = cid;
        const url = download(owner, part.blobId, part.name, part.type);
        if (node.getAttribute('src') !== url) node.src = url;
      } else node.remove();
    }
  }, [value, images, owner]);
  function input() {
    const box = ref.current!.cloneNode(true) as HTMLElement;
    for (const node of box.querySelectorAll('img'))
      node.setAttribute('src', 'cid:' + node.dataset.cid);
    const html = clean(box.innerHTML);
    last.current = html;
    changed(html, ref.current!.innerText);
  }
  function command(name: string) {
    ref.current?.focus();
    let arg = '';
    if (name === 'createLink') {
      arg = prompt('Link address', 'https://') || '';
      if (!/^(https?:\/\/|mailto:)/i.test(arg)) return;
    }
    document.execCommand(name, false, arg);
    input();
  }
  return (
    <>
      <div className="inline-actions format-tools">
        {(
          [
            ['bold', textLabel('Bold')],
            ['italic', textLabel('Italic')],
            ['underline', textLabel('Underline')],
            ['insertUnorderedList', textLabel('Bullets')],
            ['insertOrderedList', textLabel('Numbered list')],
            ['createLink', textLabel('Link')],
            ['removeFormat', textLabel('Clear formatting')],
          ] as const
        ).map(([cmd, label]) => (
          <button
            type="button"
            className="text-button"
            key={cmd}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => command(cmd)}
          >
            {label}
          </button>
        ))}
        <label className="text-button attachment-picker">
          Inline image
          <input
            type="file"
            accept="image/png,image/jpeg,image/gif,image/webp"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) inline(file);
              e.target.value = '';
            }}
          />
        </label>
      </div>
      <div
        role="textbox"
        aria-multiline="true"
        aria-label="Message"
        ref={ref}
        className="message-editor rich"
        contentEditable={!disabled}
        onInput={input}
        onPaste={(e) => {
          e.preventDefault();
          document.execCommand('insertText', false, e.clipboardData.getData('text/plain'));
        }}
        onDrop={(e) => e.preventDefault()}
      />
    </>
  );
}
