import type { Server, TrafficBytes } from '../../../types'

export function billedBytes({ upload, download }: TrafficBytes, mode: Server['traffic_mode']) {
  switch (mode) {
    case 'upload': return upload
    case 'download': return download
    case 'max': return Math.max(upload, download)
    default: return upload + download
  }
}
