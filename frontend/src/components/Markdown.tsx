import type { ReactNode } from 'react'

// Markdown renders the guidance and document samples written for Pahredar:
// headings, paragraphs, bullet/numbered lists (nested by two spaces), tables,
// fenced code, blockquotes (shown as callouts), horizontal rules, and inline
// **bold**, *italic*, `code`, [links](url) and {{placeholders}}. It builds
// React elements — no raw HTML — so content can never inject markup.

type Block =
  | { t: 'h'; level: number; text: string }
  | { t: 'p'; text: string }
  | { t: 'list'; ordered: boolean; items: { depth: number; text: string }[] }
  | { t: 'table'; head: string[]; rows: string[][] }
  | { t: 'code'; text: string }
  | { t: 'quote'; text: string }
  | { t: 'hr' }

function parse(src: string): Block[] {
  const lines = src.replace(/\r/g, '').split('\n')
  const out: Block[] = []
  let i = 0
  const isList = (l: string) => /^\s*([-*]|\d+\.)\s+/.test(l)
  const isTable = (l: string) => /^\s*\|.*\|\s*$/.test(l)
  while (i < lines.length) {
    const l = lines[i]
    if (!l.trim()) { i++; continue }
    if (l.startsWith('```')) {
      const buf: string[] = []
      i++
      while (i < lines.length && !lines[i].startsWith('```')) buf.push(lines[i++])
      i++
      out.push({ t: 'code', text: buf.join('\n') })
      continue
    }
    const h = l.match(/^(#{1,4})\s+(.*)$/)
    if (h) { out.push({ t: 'h', level: h[1].length, text: h[2] }); i++; continue }
    if (/^\s*(---|\*\*\*)\s*$/.test(l)) { out.push({ t: 'hr' }); i++; continue }
    if (l.startsWith('>')) {
      const buf: string[] = []
      while (i < lines.length && lines[i].startsWith('>')) buf.push(lines[i++].replace(/^>\s?/, ''))
      out.push({ t: 'quote', text: buf.join(' ') })
      continue
    }
    if (isTable(l)) {
      const rows: string[][] = []
      while (i < lines.length && isTable(lines[i])) {
        const cells = lines[i].trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim())
        if (!cells.every((c) => /^:?-{2,}:?$/.test(c))) rows.push(cells)
        i++
      }
      out.push({ t: 'table', head: rows[0] ?? [], rows: rows.slice(1) })
      continue
    }
    if (isList(l)) {
      const ordered = /^\s*\d+\./.test(l)
      const items: { depth: number; text: string }[] = []
      while (i < lines.length && (isList(lines[i]) || (lines[i].startsWith('  ') && lines[i].trim() && items.length))) {
        const m = lines[i].match(/^(\s*)([-*]|\d+\.)\s+(.*)$/)
        if (m) items.push({ depth: Math.floor(m[1].length / 2), text: m[3] })
        else items[items.length - 1].text += ' ' + lines[i].trim()
        i++
      }
      out.push({ t: 'list', ordered, items })
      continue
    }
    const buf: string[] = []
    while (i < lines.length && lines[i].trim() && !isList(lines[i]) && !isTable(lines[i]) && !lines[i].startsWith('#') && !lines[i].startsWith('```') && !lines[i].startsWith('>')) buf.push(lines[i++].trim())
    out.push({ t: 'p', text: buf.join(' ') })
  }
  return out
}

// inline: **bold**, *italic*, `code`, [text](url), {{placeholder}}
export function Inline({ text }: { text: string }) {
  const parts: ReactNode[] = []
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)\s]+\)|\{\{[^}]+\}\}|\*[^*\s][^*]*\*)/g
  let last = 0
  let m: RegExpExecArray | null
  let k = 0
  while ((m = re.exec(text))) {
    if (m.index > last) parts.push(text.slice(last, m.index))
    const tok = m[0]
    if (tok.startsWith('**')) parts.push(<strong key={k++} className="font-semibold text-zinc-100">{tok.slice(2, -2)}</strong>)
    else if (tok.startsWith('`')) parts.push(<code key={k++} className="rounded bg-zinc-800 px-1 py-px font-mono text-[0.85em] text-zinc-200">{tok.slice(1, -1)}</code>)
    else if (tok.startsWith('{{')) parts.push(<mark key={k++} title="Replace with your own value" className="rounded bg-amber-500/15 px-1 text-amber-200 ring-1 ring-amber-500/25">{tok.slice(2, -2)}</mark>)
    else if (tok.startsWith('[')) {
      const lm = tok.match(/^\[([^\]]+)\]\(([^)\s]+)\)$/)!
      const safe = /^(https?:\/\/|\/)/.test(lm[2])
      parts.push(safe ? <a key={k++} href={lm[2]} target={lm[2].startsWith('/') ? undefined : '_blank'} rel="noreferrer" className="text-sky-300 hover:text-sky-200">{lm[1]}</a> : lm[1])
    } else parts.push(<em key={k++}>{tok.slice(1, -1)}</em>)
    last = m.index + tok.length
  }
  if (last < text.length) parts.push(text.slice(last))
  return <>{parts}</>
}

export function Markdown({ text, compact }: { text: string; compact?: boolean }) {
  const blocks = parse(text)
  return (
    <div className={`space-y-3 text-sm leading-relaxed text-zinc-300 ${compact ? '' : 'max-w-none'}`}>
      {blocks.map((b, i) => {
        switch (b.t) {
          case 'h': {
            const cls = ['text-xl font-bold text-white', 'mt-2 text-lg font-semibold text-white', 'mt-1 text-base font-semibold text-zinc-100', 'text-sm font-semibold text-zinc-200'][b.level - 1]
            return <div key={i} role="heading" aria-level={b.level} className={cls}><Inline text={b.text} /></div>
          }
          case 'p': return <p key={i}><Inline text={b.text} /></p>
          case 'hr': return <hr key={i} className="border-zinc-800" />
          case 'quote': return <div key={i} className="rounded-lg border-l-4 border-amber-500/60 bg-amber-500/[0.06] px-4 py-2.5 text-amber-100/90"><Inline text={b.text} /></div>
          case 'code': return <pre key={i} className="overflow-x-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-zinc-300 ring-1 ring-zinc-800">{b.text}</pre>
          case 'table': return (
            <div key={i} className="overflow-x-auto rounded-lg ring-1 ring-zinc-800">
              <table className="w-full text-left text-[13px]" style={b.head.length > 5 ? { minWidth: `${b.head.length * 8.5}rem` } : undefined}>
                <thead className="bg-zinc-900/80 text-xs text-zinc-400"><tr>{b.head.map((h, j) => <th key={j} className="px-3 py-2 font-medium"><Inline text={h} /></th>)}</tr></thead>
                <tbody className="divide-y divide-zinc-800/70">{b.rows.map((r, j) => <tr key={j}>{r.map((c, x) => <td key={x} className="px-3 py-2 align-top text-zinc-300"><Inline text={c} /></td>)}</tr>)}</tbody>
              </table>
            </div>
          )
          case 'list': {
            const Tag = b.ordered ? 'ol' : 'ul'
            return (
              <Tag key={i} className={`space-y-1 ${b.ordered ? 'list-decimal' : 'list-disc'} pl-5 marker:text-zinc-500`}>
                {b.items.map((it, j) => <li key={j} style={{ marginLeft: `${it.depth * 1.25}rem` }}><Inline text={it.text} /></li>)}
              </Tag>
            )
          }
        }
      })}
    </div>
  )
}
