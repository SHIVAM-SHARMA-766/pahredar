import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { api } from '../api/client'
import type { Tone } from './attack'

// Shared metadata and indexes for the CWE and CAPEC explorers.

// CWE abstraction levels, most general first.
export const CWE_ABSTRACTIONS: { key: string; tone: Tone; blurb: string }[] = [
  { key: 'Pillar', tone: 'red', blurb: 'Highest-level theme every weakness rolls up to.' },
  { key: 'Class', tone: 'orange', blurb: 'Abstract weakness, independent of language or technology.' },
  { key: 'Base', tone: 'amber', blurb: 'Specific enough to suggest detection and prevention.' },
  { key: 'Variant', tone: 'sky', blurb: 'Tied to a particular language, technology or resource.' },
  { key: 'Compound', tone: 'violet', blurb: 'A chain or composite of other weaknesses.' },
]

export const CAPEC_ABSTRACTIONS: { key: string; tone: Tone; blurb: string }[] = [
  { key: 'Meta', tone: 'red', blurb: 'Abstract characterisation of a methodology.' },
  { key: 'Standard', tone: 'amber', blurb: 'A specific methodology or technique.' },
  { key: 'Detailed', tone: 'sky', blurb: 'Low-level detail on a specific technique and technology.' },
]

// CAPEC typical severity, high to low.
export const SEVERITIES: { key: string; tone: Tone }[] = [
  { key: 'Very High', tone: 'rose' },
  { key: 'High', tone: 'orange' },
  { key: 'Medium', tone: 'amber' },
  { key: 'Low', tone: 'sky' },
  { key: 'Very Low', tone: 'zinc' },
]

export function abstractionTone(list: { key: string; tone: Tone }[], v?: string | null): Tone {
  return list.find((a) => a.key === v)?.tone ?? 'zinc'
}

export function severityTone(v?: string | null): Tone {
  return SEVERITIES.find((s) => s.key === v)?.tone ?? 'zinc'
}

export const STATUS_TONE: Record<string, Tone> = { Stable: 'emerald', Draft: 'amber', Incomplete: 'zinc', Deprecated: 'red', Obsolete: 'red' }

export function cweNum(id: string) {
  return id.replace('CWE-', '')
}

// Full CWE / CAPEC lists (≈1k / ≈600 rows), cached for the session; detail
// pages use them to name related ids.
export function useCweIndex() {
  const q = useQuery({ queryKey: ['cwes-all'], queryFn: () => api.cwes(undefined, 2000), staleTime: 10 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.id, c])), [q.data])
  return { ...q, byId }
}

export function useCapecIndex() {
  const q = useQuery({ queryKey: ['capec-all'], queryFn: () => api.capec(undefined, 2000), staleTime: 10 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.id, c])), [q.data])
  return { ...q, byId }
}
