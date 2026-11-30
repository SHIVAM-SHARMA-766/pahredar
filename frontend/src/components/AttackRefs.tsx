import { Link } from 'react-router'
import { Card } from './ui'

// RefList renders a titled set of ATT&CK entity references as chips linking to
// their detail pages, resolving ids to names via a map.
export function RefList({ title, ids, names, to }: { title: string; ids: string[]; names: Map<string, string>; to: string }) {
  if (!ids || ids.length === 0) return null
  return (
    <Card title={`${title} (${ids.length})`}>
      <div className="flex flex-wrap gap-1.5">
        {ids.map((id) => (
          <Link key={id} to={`${to}/${id}`} className="inline-flex items-center gap-1.5 rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-300 hover:bg-zinc-700 hover:text-cyan-200">
            <span className="font-mono text-zinc-500">{id}</span>
            <span className="max-w-[16rem] truncate">{names.get(id) ?? id}</span>
          </Link>
        ))}
      </div>
    </Card>
  )
}
