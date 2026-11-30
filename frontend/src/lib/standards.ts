import { useQuery } from '@tanstack/react-query'
import { Landmark, Radar, RotateCcw, Search, Shield, Siren } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMemo } from 'react'
import { api } from '../api/client'
import type { Tone } from './attack'

// Shared metadata and data hooks for the Standards explorer (NIST 800-53,
// CSF 2.0, OpenCRE).

export const FAMILIES: Record<string, string> = {
  AC: 'Access Control', AT: 'Awareness and Training', AU: 'Audit and Accountability', CA: 'Assessment, Authorization and Monitoring',
  CM: 'Configuration Management', CP: 'Contingency Planning', IA: 'Identification and Authentication', IR: 'Incident Response',
  MA: 'Maintenance', MP: 'Media Protection', PE: 'Physical and Environmental Protection', PL: 'Planning', PM: 'Program Management',
  PS: 'Personnel Security', PT: 'PII Processing and Transparency', RA: 'Risk Assessment', SA: 'System and Services Acquisition',
  SC: 'System and Communications Protection', SI: 'System and Information Integrity', SR: 'Supply Chain Risk Management',
}

const FAMILY_TONES: Tone[] = ['emerald', 'sky', 'violet', 'amber', 'rose', 'cyan', 'orange', 'indigo', 'teal', 'pink', 'yellow', 'fuchsia']
export function familyTone(f: string): Tone {
  const keys = Object.keys(FAMILIES)
  const i = keys.indexOf(f)
  return i < 0 ? 'zinc' : FAMILY_TONES[i % FAMILY_TONES.length]
}

// CSF 2.0's six functions, in lifecycle order.
export const CSF_FUNCTIONS: Record<string, { icon: LucideIcon; tone: Tone; label: string }> = {
  GV: { icon: Landmark, tone: 'violet', label: 'Govern' },
  ID: { icon: Search, tone: 'sky', label: 'Identify' },
  PR: { icon: Shield, tone: 'amber', label: 'Protect' },
  DE: { icon: Radar, tone: 'cyan', label: 'Detect' },
  RS: { icon: Siren, tone: 'rose', label: 'Respond' },
  RC: { icon: RotateCcw, tone: 'emerald', label: 'Recover' },
}

export const NIST_80053_URL = 'https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final'
export const CTID_MAPPINGS_URL = 'https://center-for-threat-informed-defense.github.io/mappings-explorer/'

const forever = { staleTime: 30 * 60_000 }

export function useControls() {
  const q = useQuery({ queryKey: ['compliance'], queryFn: () => api.compliance(), ...forever })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.control_id, c])), [q.data])
  return { ...q, byId }
}
export const useCsf = () => useQuery({ queryKey: ['csf'], queryFn: () => api.csf(), ...forever })
export const useOpenCre = () => useQuery({ queryKey: ['opencre'], queryFn: () => api.opencre(), ...forever })

// Where an OpenCRE standard reference can open inside this app.
export function creInternalLink(name: string, section: string): string | null {
  const n = name.toLowerCase()
  const sec = section.trim()
  if (n === 'cwe' && /^\d+$/.test(sec)) return `/cwe/CWE-${sec}`
  if (n.startsWith('asvs')) return '/owasp/asvs'
  if (n.includes('web security testing guide')) return '/owasp/wstg'
  return null
}
