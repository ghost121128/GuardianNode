// Matches indicate traffic worth reviewing. A match does not prove compromise.
export const rules = [
  [
    'GN-101',
    'Port scan pattern',
    'High',
    77,
    'At least 12 distinct TCP destination ports from one source to one host in a five-second window.',
    'Check whether the source is an approved inventory service.',
  ],
  [
    'GN-102',
    'Database access attempt',
    'Critical',
    94,
    'Inbound TCP traffic to port 3306, 5432 or 27017.',
    'Check firewall policy and database access logs for an accepted connection.',
  ],
  [
    'GN-103',
    'Remote administration traffic',
    'High',
    81,
    'Inbound TCP traffic to SSH or remote desktop ports 22 or 3389.',
    'Confirm the source belongs to an authorized administrator.',
  ],
  [
    'GN-104',
    'DNS request spike',
    'Medium',
    56,
    'At least 300 outbound UDP packets to one resolver on port 53 within five seconds.',
    'Review resolver logs and the workload that generated these requests.',
  ],
  [
    'GN-105',
    'Legacy service traffic',
    'Medium',
    48,
    'Inbound TCP traffic to FTP or Telnet service ports 21 or 23.',
    'Verify that this service is required and review its exposure.',
  ],
  [
    'GN-106',
    'Large outbound transfer',
    'Critical',
    90,
    'At least 25 MiB sent to a single external destination and port within five seconds.',
    'Check for expected backup or synchronization activity.',
  ],
].map(([id, name, severity, score, description, advice]) => ({
  id,
  name,
  severity,
  score,
  description,
  advice,
}))

export function detect({ ts, flows }, namespace) {
  const alerts = []
  const groups = new Map()
  const add = (index, flow, evidence) => {
    const { id: rule, name, severity, score } = rules[index]
    const { src, dst, port, protocol, direction } = flow
    alerts.push({
      id: `${namespace}-${ts}-${alerts.length}`,
      rule,
      name,
      severity,
      score,
      ts,
      src,
      dst,
      port,
      protocol,
      direction,
      evidence,
      status: 'Open',
    })
  }
  for (const flow of flows) {
    const { src, dst, protocol, port, direction, packets, bytes } = flow
    if (protocol === 'TCP') {
      const key = src + '>' + dst
      if (!groups.has(key)) groups.set(key, { flow, ports: new Set() })
      groups.get(key).ports.add(port)
      if (direction === 'Inbound') {
        const detail = `${packets} inbound TCP packet(s) on port ${port}`
        if ([3306, 5432, 27017].includes(port)) add(1, flow, detail)
        if ([22, 3389].includes(port)) add(2, flow, detail)
        if ([21, 23].includes(port)) add(4, flow, detail)
      }
    }
    if (direction === 'Outbound') {
      if (protocol === 'UDP' && port === 53 && packets >= 300)
        add(3, flow, `${packets} outbound DNS packets`)
      if (bytes >= 25 * 1024 ** 2) add(5, flow, `${(bytes / 1024 ** 2).toFixed(1)} MiB outbound`)
    }
  }
  for (const { flow, ports } of groups.values()) {
    if (ports.size >= 12) add(0, { ...flow, port: null }, `${ports.size} distinct destination ports`)
  }
  return alerts
}
