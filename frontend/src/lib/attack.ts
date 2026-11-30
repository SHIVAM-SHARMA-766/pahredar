import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { api } from '../api/client'

// useAttackNames resolves ATT&CK entity ids to display names from the cached
// matrix + software/group lists, so a group/technique page can show readable
// names for its related ids.
export function useAttackNames() {
  const matrix = useQuery({ queryKey: ['attack-matrix'], queryFn: () => api.attackMatrix() })
  const software = useQuery({ queryKey: ['attack-software-list'], queryFn: () => api.attackSoftwareList() })
  const groups = useQuery({ queryKey: ['attack-groups-list'], queryFn: () => api.attackGroups() })

  const technique = useMemo(() => new Map((matrix.data?.techniques ?? []).map((t) => [t.id, t.name])), [matrix.data])
  const sw = useMemo(() => new Map((software.data?.items ?? []).map((s) => [s.id, s.name])), [software.data])
  const group = useMemo(() => new Map((groups.data?.items ?? []).map((g) => [g.id, g.name])), [groups.data])

  return { technique, sw, group }
}

export const ATTACK_TABS = [
  { to: '/attack', label: 'Enterprise' },
  { to: '/attack/ics', label: 'ICS' },
  { to: '/attack/mobile', label: 'Mobile' },
  { to: '/attack/groups', label: 'Groups' },
  { to: '/attack/software', label: 'Software' },
  { to: '/attack/mitigations', label: 'Mitigations' },
  { to: '/attack/campaigns', label: 'Campaigns' },
  { to: '/attack/datasources', label: 'Data sources' },
]
