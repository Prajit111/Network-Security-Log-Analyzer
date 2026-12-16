import { ArrowUpRight } from 'lucide-react';
import type { FlowLogRecord, IncidentRecord, IncidentStatus } from '../types/security';

interface OverviewViewProps {
  flows: FlowLogRecord[];
  incidents: IncidentRecord[];
  onUpdateIncidentStatus: (incidentId: string, status: IncidentStatus) => Promise<void>;
  onInspectSourceIp: (srcIp: string) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function severityTextClass(sev: string): string {
  switch (sev) {
    case 'critical':
      return 'text-red-700 font-semibold';
    case 'high':
      return 'text-amber-700 font-semibold';
    case 'medium':
      return 'text-amber-600 font-medium';
    case 'low':
      return 'text-slate-700 font-medium';
    default:
      return 'text-emerald-700 font-medium';
  }
}

export function OverviewView({
  flows,
  incidents,
  onUpdateIncidentStatus,
  onInspectSourceIp,
}: OverviewViewProps) {
  const totalFlows = flows.length;
  const suspiciousFlows = flows.filter((f) => f.severity !== 'normal').length;
  const criticalFlows = flows.filter((f) => f.severity === 'critical').length;
  const totalBytes = flows.reduce((acc, f) => acc + f.bytes, 0);

  const protocolCounts = flows.reduce<Record<string, number>>((acc, f) => {
    acc[f.protocol] = (acc[f.protocol] ?? 0) + 1;
    return acc;
  }, {});
  const protocolEntries = Object.entries(protocolCounts).sort((a, b) => b[1] - a[1]);

  const severityOrder: Array<{ key: string; label: string; barClass: string }> = [
    { key: 'critical', label: 'Critical', barClass: 'bg-red-600' },
    { key: 'high', label: 'High', barClass: 'bg-amber-600' },
    { key: 'medium', label: 'Medium', barClass: 'bg-amber-400' },
    { key: 'low', label: 'Low', barClass: 'bg-slate-400' },
    { key: 'normal', label: 'Normal', barClass: 'bg-emerald-600' },
  ];

  return (
    <div className="space-y-6">
      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Ingested Flows</div>
          <div className="text-2xl font-bold text-slate-900 font-mono tabular-nums mt-2">
            {totalFlows.toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 mt-1">Parsed network records</div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Flagged Suspicious</div>
          <div className="text-2xl font-bold text-amber-700 font-mono tabular-nums mt-2">
            {suspiciousFlows.toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {totalFlows > 0
              ? `${((suspiciousFlows / totalFlows) * 100).toFixed(1)}% of total traffic`
              : '0.0% of total traffic'}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Critical Signatures</div>
          <div className="text-2xl font-bold text-red-700 font-mono tabular-nums mt-2">
            {criticalFlows.toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {incidents.length} grouped incident(s)
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Analyzed Volume</div>
          <div className="text-2xl font-bold text-slate-900 font-mono tabular-nums mt-2">
            {formatBytes(totalBytes)}
          </div>
          <div className="text-xs text-slate-500 mt-1">Cumulative payload bytes</div>
        </div>
      </div>

      {/* Distribution Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">Severity Distribution</h3>
            <span className="text-xs text-slate-500 font-mono tabular-nums">{totalFlows} total</span>
          </div>
          <div className="space-y-3">
            {severityOrder.map(({ key, label, barClass }) => {
              const count = flows.filter((f) => f.severity === key).length;
              const pct = totalFlows > 0 ? Math.round((count / totalFlows) * 100) : 0;
              return (
                <div key={key} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-700 font-medium">{label}</span>
                    <span className="font-mono tabular-nums text-slate-600">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-2 bg-slate-100 rounded-full overflow-hidden">
                    <div
                      className={`h-full ${barClass} transition-all duration-200`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">Protocol Breakdown</h3>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {protocolEntries.length} protocol(s)
            </span>
          </div>
          <div className="space-y-3">
            {protocolEntries.map(([proto, count]) => {
              const pct = totalFlows > 0 ? Math.round((count / totalFlows) * 100) : 0;
              const bytesForProto = flows
                .filter((f) => f.protocol === proto)
                .reduce((acc, f) => acc + f.bytes, 0);
              return (
                <div key={proto} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-slate-800">{proto}</span>
                    <span className="font-mono tabular-nums text-slate-600">
                      {count} flows · {formatBytes(bytesForProto)}
                    </span>
                  </div>
                  <div className="h-2 bg-slate-100 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-blue-600 transition-all duration-200"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Incident Summary Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">SQL-Grouped Incident Summaries</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Suspicious flows aggregated by source IP and detection signature
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500">
            {incidents.length} incident(s)
          </span>
        </div>

        {incidents.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-500">
            No suspicious patterns detected in the active capture.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="px-4 py-2.5">Source IP</th>
                  <th className="px-4 py-2.5">Threat Category</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5 text-right">Flows</th>
                  <th className="px-4 py-2.5">Target Ports</th>
                  <th className="px-4 py-2.5 text-right">Volume</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {incidents.map((inc) => (
                  <tr key={inc.id} className="hover:bg-slate-50 transition-colors">
                    <td className="px-4 py-3 font-mono font-medium text-slate-900 whitespace-nowrap">
                      {inc.srcIp}
                    </td>
                    <td className="px-4 py-3 text-slate-800">
                      <div className="font-medium">{inc.threatCategory}</div>
                      <div className="text-slate-500 mt-0.5 max-w-md truncate" title={inc.summary}>
                        {inc.summary}
                      </div>
                    </td>
                    <td className={`px-4 py-3 capitalize whitespace-nowrap ${severityTextClass(inc.severity)}`}>
                      {inc.severity}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800">
                      {inc.flowCount.toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-600 whitespace-nowrap">
                      {inc.targetPorts.length > 0 ? inc.targetPorts.join(', ') : '—'}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                      {formatBytes(inc.totalBytes)}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <select
                        aria-label={`Status for ${inc.srcIp} ${inc.threatCategory}`}
                        value={inc.status}
                        onChange={(e) =>
                          void onUpdateIncidentStatus(inc.id, e.target.value as IncidentStatus)
                        }
                        className="px-2.5 py-1 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md focus:outline-none focus:border-blue-600 cursor-pointer"
                      >
                        <option value="open">Open</option>
                        <option value="investigating">Investigating</option>
                        <option value="mitigated">Mitigated</option>
                      </select>
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onInspectSourceIp(inc.srcIp)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-800 cursor-pointer"
                      >
                        Flows
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
