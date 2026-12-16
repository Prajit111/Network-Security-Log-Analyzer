import { useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';
import type { FlowLogRecord, Severity } from '../types/security';

interface FlowTableViewProps {
  flows: FlowLogRecord[];
  initialSearch?: string;
}

function severityLabelClass(sev: Severity): string {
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

export function FlowTableView({ flows, initialSearch = '' }: FlowTableViewProps) {
  const [search, setSearch] = useState(initialSearch);
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [selectedFlow, setSelectedFlow] = useState<FlowLogRecord | null>(null);

  const protocols = useMemo(() => {
    const set = new Set(flows.map((f) => f.protocol));
    return ['ALL', ...Array.from(set).sort()];
  }, [flows]);

  const filteredFlows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return flows.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (protocolFilter !== 'ALL' && f.protocol !== protocolFilter) return false;
      if (!q) return true;
      return (
        f.srcIp.toLowerCase().includes(q) ||
        f.dstIp.toLowerCase().includes(q) ||
        String(f.dstPort).includes(q) ||
        f.threatType.toLowerCase().includes(q) ||
        f.ruleMatched.toLowerCase().includes(q) ||
        f.payloadSnippet.toLowerCase().includes(q)
      );
    });
  }, [flows, search, severityFilter, protocolFilter]);

  return (
    <div className="space-y-5">
      {/* Filter Toolbar */}
      <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by IP, port, threat signature, or payload..."
            className="w-full pl-9 pr-8 py-2 text-xs text-slate-900 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              aria-label="Clear search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
            {(['all', 'critical', 'high', 'medium', 'normal'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md capitalize transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  severityFilter === sev
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter by protocol"
            value={protocolFilter}
            onChange={(e) => setProtocolFilter(e.target.value)}
            className="px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-blue-600 cursor-pointer"
          >
            {protocols.map((p) => (
              <option key={p} value={p}>
                {p === 'ALL' ? 'All Protocols' : p}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Main Table + Optional Detail Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div
          className={`${
            selectedFlow ? 'lg:col-span-8' : 'lg:col-span-12'
          } bg-white border border-slate-200 rounded-xl overflow-hidden`}
        >
          <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200">
            <h3 className="text-sm font-semibold text-slate-900">Parsed Network Flows</h3>
            <span className="text-xs font-mono tabular-nums text-slate-500">
              Showing {filteredFlows.length} of {flows.length}
            </span>
          </div>

          {filteredFlows.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-500">
              No flow records match the current filters.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                    <th className="px-4 py-2.5">Timestamp</th>
                    <th className="px-4 py-2.5">Source</th>
                    <th className="px-4 py-2.5">Destination</th>
                    <th className="px-4 py-2.5">Proto</th>
                    <th className="px-4 py-2.5 text-right">Bytes</th>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Detection</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {filteredFlows.map((flow) => {
                    const isSelected = selectedFlow?.id === flow.id;
                    return (
                      <tr
                        key={flow.id}
                        onClick={() => setSelectedFlow(flow)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">
                          {flow.timestamp.replace('T', ' ').replace('Z', '')}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-900 whitespace-nowrap">
                          {flow.srcIp}:{flow.srcPort}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-900 whitespace-nowrap">
                          {flow.dstIp}:{flow.dstPort}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                          {flow.protocol}
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums text-right text-slate-800 whitespace-nowrap">
                          {flow.bytes.toLocaleString()}
                        </td>
                        <td
                          className={`px-4 py-2.5 capitalize whitespace-nowrap ${severityLabelClass(
                            flow.severity,
                          )}`}
                        >
                          {flow.severity}
                        </td>
                        <td className="px-4 py-2.5 text-slate-700 max-w-[220px] truncate">
                          {flow.threatType}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {selectedFlow && (
          <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs text-slate-500">Flow Telemetry Detail</div>
                <h4 className="text-sm font-semibold text-slate-900 mt-0.5">
                  {selectedFlow.threatType}
                </h4>
              </div>
              <button
                type="button"
                onClick={() => setSelectedFlow(null)}
                aria-label="Close detail panel"
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-y-3 gap-x-4 text-xs border-t border-b border-slate-100 py-3.5">
              <div>
                <div className="text-slate-500">Severity</div>
                <div className={`capitalize mt-0.5 ${severityLabelClass(selectedFlow.severity)}`}>
                  {selectedFlow.severity}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Rule Matched</div>
                <div className="font-mono text-slate-900 mt-0.5">{selectedFlow.ruleMatched}</div>
              </div>
              <div>
                <div className="text-slate-500">Source Socket</div>
                <div className="font-mono text-slate-900 mt-0.5">
                  {selectedFlow.srcIp}:{selectedFlow.srcPort}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Destination Socket</div>
                <div className="font-mono text-slate-900 mt-0.5">
                  {selectedFlow.dstIp}:{selectedFlow.dstPort}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Protocol / Flags</div>
                <div className="font-mono text-slate-900 mt-0.5">
                  {selectedFlow.protocol} · {selectedFlow.flags || 'NONE'}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Packets / Bytes</div>
                <div className="font-mono tabular-nums text-slate-900 mt-0.5">
                  {selectedFlow.packets} pkts · {selectedFlow.bytes.toLocaleString()} B
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-slate-600">Payload Snippet</div>
              <pre className="p-3 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-lg whitespace-pre-wrap break-all">
                {selectedFlow.payloadSnippet || '(no payload captured)'}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
