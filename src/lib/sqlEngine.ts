import type { FlowLogRecord, IncidentRecord, SqlQueryResult } from '../types/security';

export interface PresetSqlReport {
  id: string;
  title: string;
  description: string;
  sql: string;
}

export const PRESET_SQL_REPORTS: PresetSqlReport[] = [
  {
    id: 'top-suspicious-ips',
    title: 'Suspicious Source IPs by Byte Volume',
    description: 'Aggregates flagged flows by source IP, showing total hits, bytes transferred, and highest severity.',
    sql: `SELECT src_ip, COUNT(*) AS hit_count, SUM(bytes) AS total_bytes, MAX(severity) AS max_severity
FROM flow_logs
WHERE severity != 'normal'
GROUP BY src_ip
ORDER BY hit_count DESC, total_bytes DESC
LIMIT 20`,
  },
  {
    id: 'port-scan-fanout',
    title: 'Port Scan Fan-Out per Source IP',
    description: 'Counts distinct destination ports contacted by each source IP to highlight reconnaissance sweeps.',
    sql: `SELECT src_ip, COUNT(DISTINCT dst_port) AS distinct_ports, COUNT(*) AS total_flows, SUM(bytes) AS total_bytes
FROM flow_logs
GROUP BY src_ip
ORDER BY distinct_ports DESC
LIMIT 15`,
  },
  {
    id: 'payload-signatures',
    title: 'Payload Signature Detections (SQLi / RCE / Traversal)',
    description: 'Lists every flow triggered by deep packet payload inspection signatures.',
    sql: `SELECT timestamp, src_ip, dst_ip, dst_port, severity, threat_type, rule_matched, payload_snippet
FROM flow_logs
WHERE rule_matched LIKE 'SIG_%'
ORDER BY timestamp DESC
LIMIT 50`,
  },
  {
    id: 'protocol-breakdown',
    title: 'Traffic & Threat Breakdown by Protocol',
    description: 'Summarizes packet counts, bytes, and average flow size grouped by L4 protocol and severity.',
    sql: `SELECT protocol, severity, COUNT(*) AS flow_count, SUM(bytes) AS total_bytes, AVG(bytes) AS avg_bytes
FROM flow_logs
GROUP BY protocol, severity
ORDER BY total_bytes DESC`,
  },
  {
    id: 'incident-summary',
    title: 'Executive Incident Summary Report',
    description: 'Queries aggregated security incidents ordered by severity and flow count.',
    sql: `SELECT src_ip, threat_category, severity, status, flow_count, total_bytes, first_seen, last_seen
FROM incidents
ORDER BY flow_count DESC
LIMIT 25`,
  },
];

type RowObject = Record<string, string | number>;

function mapFlowToSqlRow(f: FlowLogRecord): RowObject {
  return {
    id: f.id,
    timestamp: f.timestamp,
    src_ip: f.srcIp,
    src_port: f.srcPort,
    dst_ip: f.dstIp,
    dst_port: f.dstPort,
    protocol: f.protocol,
    bytes: f.bytes,
    packets: f.packets,
    flags: f.flags,
    payload_snippet: f.payloadSnippet,
    severity: f.severity,
    threat_type: f.threatType,
    rule_matched: f.ruleMatched,
  };
}

function mapIncidentToSqlRow(inc: IncidentRecord): RowObject {
  return {
    id: inc.id,
    src_ip: inc.srcIp,
    threat_category: inc.threatCategory,
    severity: inc.severity,
    status: inc.status,
    flow_count: inc.flowCount,
    total_bytes: inc.totalBytes,
    target_ports: inc.targetPorts.join(', '),
    first_seen: inc.firstSeen,
    last_seen: inc.lastSeen,
    summary: inc.summary,
  };
}

function splitTopLevel(expr: string, sep: string): string[] {
  const parts: string[] = [];
  let buf = '';
  let depth = 0;
  let inSingle = false;

  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === "'" && expr[i - 1] !== '\\') {
      inSingle = !inSingle;
      buf += ch;
      continue;
    }
    if (!inSingle) {
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      if (depth === 0 && expr.slice(i, i + sep.length).toUpperCase() === sep.toUpperCase()) {
        const prev = i === 0 ? ' ' : expr[i - 1];
        const next = i + sep.length >= expr.length ? ' ' : expr[i + sep.length];
        if (sep === ',' || (/\s/.test(prev) && /\s/.test(next))) {
          parts.push(buf.trim());
          buf = '';
          i += sep.length - 1;
          continue;
        }
      }
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  return parts;
}

function stripQuotes(val: string): string {
  const t = val.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1);
  }
  return t;
}

function parseValue(raw: string): string | number {
  const t = raw.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1);
  }
  const num = Number(t);
  return !Number.isNaN(num) && t !== '' ? num : t;
}

function evalCondition(row: RowObject, cond: string): boolean {
  const trimmed = cond.trim();
  if (!trimmed) return true;

  // Handle OR first (lower precedence)
  const orParts = splitTopLevel(trimmed, 'OR');
  if (orParts.length > 1) {
    return orParts.some((p) => evalCondition(row, p));
  }

  // Handle AND
  const andParts = splitTopLevel(trimmed, 'AND');
  if (andParts.length > 1) {
    return andParts.every((p) => evalCondition(row, p));
  }

  // Strip surrounding parens
  if (trimmed.startsWith('(') && trimmed.endsWith(')')) {
    return evalCondition(row, trimmed.slice(1, -1));
  }

  // LIKE
  const likeMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s+(NOT\s+)?LIKE\s+(.+)$/i);
  if (likeMatch) {
    const [, col, notFlag, rawPattern] = likeMatch;
    const cellVal = String(row[col] ?? '');
    const patternStr = stripQuotes(rawPattern)
      .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      .replace(/%/g, '.*')
      .replace(/_/g, '.');
    const regex = new RegExp(`^${patternStr}$`, 'i');
    const matched = regex.test(cellVal);
    return notFlag ? !matched : matched;
  }

  // IN (...)
  const inMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s+(NOT\s+)?IN\s*\((.+)\)$/i);
  if (inMatch) {
    const [, col, notFlag, listStr] = inMatch;
    const cellVal = row[col];
    const items = splitTopLevel(listStr, ',').map((s) => parseValue(s));
    const matched = items.some((it) => String(it).toLowerCase() === String(cellVal ?? '').toLowerCase());
    return notFlag ? !matched : matched;
  }

  // Comparison operators
  const opMatch = trimmed.match(/^([a-zA-Z0-9_]+)\s*(!=|<>|>=|<=|=|>|<)\s*(.+)$/);
  if (opMatch) {
    const [, col, op, rawRhs] = opMatch;
    const lhs = row[col];
    const rhs = parseValue(rawRhs);

    if (lhs === undefined) return false;

    const lhsNum = typeof lhs === 'number' ? lhs : Number(lhs);
    const rhsNum = typeof rhs === 'number' ? rhs : Number(rhs);
    const bothNum = !Number.isNaN(lhsNum) && !Number.isNaN(rhsNum) && String(lhs) !== '' && String(rhs) !== '';

    switch (op) {
      case '=':
        return bothNum
          ? lhsNum === rhsNum
          : String(lhs).toLowerCase() === String(rhs).toLowerCase();
      case '!=':
      case '<>':
        return bothNum
          ? lhsNum !== rhsNum
          : String(lhs).toLowerCase() !== String(rhs).toLowerCase();
      case '>':
        return bothNum ? lhsNum > rhsNum : String(lhs) > String(rhs);
      case '<':
        return bothNum ? lhsNum < rhsNum : String(lhs) < String(rhs);
      case '>=':
        return bothNum ? lhsNum >= rhsNum : String(lhs) >= String(rhs);
      case '<=':
        return bothNum ? lhsNum <= rhsNum : String(lhs) <= String(rhs);
    }
  }

  throw new Error(`Unsupported WHERE predicate: "${trimmed}"`);
}

interface SelectField {
  expr: string;
  alias: string;
  agg?: 'COUNT' | 'COUNT_DISTINCT' | 'SUM' | 'AVG' | 'MAX' | 'MIN';
  targetCol?: string;
}

function parseSelectFields(selectClause: string, sampleRow: RowObject | undefined): SelectField[] {
  if (selectClause.trim() === '*') {
    if (!sampleRow) return [];
    return Object.keys(sampleRow).map((k) => ({ expr: k, alias: k, targetCol: k }));
  }

  return splitTopLevel(selectClause, ',').map((rawPart) => {
    const asMatch = rawPart.match(/^(.+?)\s+AS\s+([a-zA-Z0-9_]+)$/i);
    const expr = (asMatch ? asMatch[1] : rawPart).trim();
    const alias = (asMatch ? asMatch[2] : expr).trim();

    const distinctMatch = expr.match(/^COUNT\s*\(\s*DISTINCT\s+([a-zA-Z0-9_]+)\s*\)$/i);
    if (distinctMatch) {
      return {
        expr,
        alias: asMatch ? alias : `distinct_${distinctMatch[1]}`,
        agg: 'COUNT_DISTINCT',
        targetCol: distinctMatch[1],
      };
    }

    const aggMatch = expr.match(/^(COUNT|SUM|AVG|MAX|MIN)\s*\(\s*(\*|[a-zA-Z0-9_]+)\s*\)$/i);
    if (aggMatch) {
      const fn = aggMatch[1].toUpperCase() as 'COUNT' | 'SUM' | 'AVG' | 'MAX' | 'MIN';
      const col = aggMatch[2];
      return {
        expr,
        alias: asMatch ? alias : `${fn.toLowerCase()}_${col === '*' ? 'all' : col}`,
        agg: fn,
        targetCol: col,
      };
    }

    return { expr, alias, targetCol: expr };
  });
}

const SEVERITY_ORDER: Record<string, number> = {
  normal: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function computeAggregate(field: SelectField, groupRows: RowObject[]): string | number {
  const col = field.targetCol ?? '';
  switch (field.agg) {
    case 'COUNT':
      return col === '*'
        ? groupRows.length
        : groupRows.filter((r) => r[col] !== undefined && r[col] !== '').length;
    case 'COUNT_DISTINCT': {
      const set = new Set(groupRows.map((r) => String(r[col] ?? '')));
      return set.size;
    }
    case 'SUM':
      return groupRows.reduce((acc, r) => acc + (Number(r[col]) || 0), 0);
    case 'AVG': {
      if (groupRows.length === 0) return 0;
      const sum = groupRows.reduce((acc, r) => acc + (Number(r[col]) || 0), 0);
      return Math.round((sum / groupRows.length) * 100) / 100;
    }
    case 'MAX': {
      if (col === 'severity') {
        return groupRows.reduce((best, r) => {
          const val = String(r[col] ?? 'normal');
          return (SEVERITY_ORDER[val] ?? 0) > (SEVERITY_ORDER[best] ?? 0) ? val : best;
        }, 'normal');
      }
      const nums = groupRows.map((r) => Number(r[col]));
      if (nums.every((n) => !Number.isNaN(n))) return Math.max(...nums);
      return groupRows.map((r) => String(r[col] ?? '')).sort().pop() ?? '';
    }
    case 'MIN': {
      const nums = groupRows.map((r) => Number(r[col]));
      if (nums.every((n) => !Number.isNaN(n))) return Math.min(...nums);
      return groupRows.map((r) => String(r[col] ?? '')).sort()[0] ?? '';
    }
    default:
      return groupRows[0]?.[col] ?? '';
  }
}

export function executeSqlQuery(
  rawSql: string,
  flows: FlowLogRecord[],
  incidents: IncidentRecord[],
): SqlQueryResult {
  const start = performance.now();
  try {
    const cleaned = rawSql.replace(/;\s*$/, '').replace(/\s+/g, ' ').trim();
    if (!cleaned) {
      throw new Error('Enter a SQL SELECT statement to run a report.');
    }

    const match = cleaned.match(
      /^SELECT\s+(.+?)\s+FROM\s+([a-zA-Z0-9_]+)(?:\s+WHERE\s+(.+?))?(?:\s+GROUP\s+BY\s+(.+?))?(?:\s+ORDER\s+BY\s+(.+?))?(?:\s+LIMIT\s+(\d+))?$/i,
    );

    if (!match) {
      throw new Error(
        'Syntax error. Supported format: SELECT <cols> FROM <flow_logs|incidents> [WHERE ...] [GROUP BY ...] [ORDER BY ...] [LIMIT n]',
      );
    }

    const [, selectClause, tableNameRaw, whereClause, groupByClause, orderByClause, limitStr] = match;
    const tableName = tableNameRaw.toLowerCase();

    let sourceRows: RowObject[];
    if (tableName === 'flow_logs') {
      sourceRows = flows.map(mapFlowToSqlRow);
    } else if (tableName === 'incidents') {
      sourceRows = incidents.map(mapIncidentToSqlRow);
    } else {
      throw new Error(`Unknown table "${tableNameRaw}". Available tables: flow_logs, incidents.`);
    }

    // 1. WHERE filter
    const filteredRows = whereClause
      ? sourceRows.filter((row) => evalCondition(row, whereClause))
      : sourceRows;

    const fields = parseSelectFields(selectClause, filteredRows[0] ?? sourceRows[0]);
    const hasAgg = fields.some((f) => Boolean(f.agg));

    let projectedRows: RowObject[];

    if (groupByClause || hasAgg) {
      const groupCols = groupByClause
        ? splitTopLevel(groupByClause, ',').map((c) => c.trim())
        : [];
      const groups = new Map<string, RowObject[]>();

      for (const row of filteredRows) {
        const key = groupCols.map((c) => String(row[c] ?? '')).join('||');
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key)!.push(row);
      }

      if (groups.size === 0 && !groupByClause) {
        groups.set('__all__', []);
      }

      projectedRows = Array.from(groups.values()).map((groupRows) => {
        const out: RowObject = {};
        for (const f of fields) {
          if (f.agg) {
            out[f.alias] = computeAggregate(f, groupRows);
          } else {
            out[f.alias] = groupRows[0]?.[f.targetCol ?? ''] ?? '';
          }
        }
        return out;
      });
    } else {
      projectedRows = filteredRows.map((row) => {
        const out: RowObject = {};
        for (const f of fields) {
          out[f.alias] = row[f.targetCol ?? ''] ?? '';
        }
        return out;
      });
    }

    // 2. ORDER BY
    if (orderByClause) {
      const orderSpecs = splitTopLevel(orderByClause, ',').map((part) => {
        const [col, dirRaw] = part.trim().split(/\s+/);
        return { col, desc: (dirRaw ?? 'ASC').toUpperCase() === 'DESC' };
      });

      projectedRows.sort((a, b) => {
        for (const spec of orderSpecs) {
          const av = a[spec.col];
          const bv = b[spec.col];
          if (av === bv) continue;
          const aNum = typeof av === 'number' ? av : Number(av);
          const bNum = typeof bv === 'number' ? bv : Number(bv);
          let cmp = 0;
          if (!Number.isNaN(aNum) && !Number.isNaN(bNum) && av !== '' && bv !== '') {
            cmp = aNum - bNum;
          } else {
            cmp = String(av ?? '').localeCompare(String(bv ?? ''));
          }
          if (cmp !== 0) return spec.desc ? -cmp : cmp;
        }
        return 0;
      });
    }

    // 3. LIMIT
    const limit = limitStr ? Math.max(1, Number.parseInt(limitStr, 10)) : 500;
    const limited = projectedRows.slice(0, limit);
    const columns = fields.map((f) => f.alias);

    return {
      columns,
      rows: limited,
      executionMs: Math.max(0.1, Math.round((performance.now() - start) * 10) / 10),
      rowCount: limited.length,
    };
  } catch (err) {
    return {
      columns: [],
      rows: [],
      executionMs: Math.max(0.1, Math.round((performance.now() - start) * 10) / 10),
      rowCount: 0,
      error: err instanceof Error ? err.message : 'Failed to execute SQL query.',
    };
  }
}
