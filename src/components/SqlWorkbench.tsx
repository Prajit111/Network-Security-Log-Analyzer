import { useMemo, useState } from 'react';
import { BookmarkPlus, Download, Play, Trash2 } from 'lucide-react';
import { executeSqlQuery, PRESET_SQL_REPORTS } from '../lib/sqlEngine';
import type { FlowLogRecord, IncidentRecord, SavedReportRecord } from '../types/security';

interface SqlWorkbenchProps {
  flows: FlowLogRecord[];
  incidents: IncidentRecord[];
  savedReports: SavedReportRecord[];
  isAuthenticated: boolean;
  onSaveReport: (title: string, description: string, sqlQuery: string) => Promise<void>;
  onDeleteReport: (reportId: string) => Promise<void>;
}

export function SqlWorkbench({
  flows,
  incidents,
  savedReports,
  isAuthenticated,
  onSaveReport,
  onDeleteReport,
}: SqlWorkbenchProps) {
  const [sqlText, setSqlText] = useState(PRESET_SQL_REPORTS[0].sql);
  const [executedSql, setExecutedSql] = useState(PRESET_SQL_REPORTS[0].sql);
  const [reportTitle, setReportTitle] = useState('');
  const [saveOpen, setSaveOpen] = useState(false);
  const [isSaving, setIsSaving] = useState(false);

  const result = useMemo(
    () => executeSqlQuery(executedSql, flows, incidents),
    [executedSql, flows, incidents],
  );

  const handleExportCsv = () => {
    if (result.columns.length === 0) return;
    const header = result.columns.join(',');
    const body = result.rows
      .map((row) =>
        result.columns
          .map((col) => {
            const val = String(row[col] ?? '');
            return val.includes(',') || val.includes('"')
              ? `"${val.replace(/"/g, '""')}"`
              : val;
          })
          .join(','),
      )
      .join('\n');
    const blob = new Blob([`${header}\n${body}`], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'incident_sql_report.csv';
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleSave = async () => {
    if (!reportTitle.trim() || !sqlText.trim()) return;
    setIsSaving(true);
    try {
      await onSaveReport(reportTitle.trim(), 'Saved SQL incident query', sqlText);
      setReportTitle('');
      setSaveOpen(false);
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Preset & Saved Reports Column */}
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          <div className="px-5 py-4">
            <h3 className="text-sm font-semibold text-slate-900">SQL Incident Templates</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Tables: <code className="text-slate-700">flow_logs</code>, <code className="text-slate-700">incidents</code>
            </p>
          </div>
          <div className="divide-y divide-slate-100">
            {PRESET_SQL_REPORTS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setSqlText(preset.sql);
                  setExecutedSql(preset.sql);
                }}
                className={`w-full text-left px-5 py-3.5 hover:bg-slate-50 transition-colors cursor-pointer ${
                  executedSql.trim() === preset.sql.trim() ? 'bg-blue-50/60' : ''
                }`}
              >
                <div className="text-sm font-medium text-slate-900">{preset.title}</div>
                <div className="text-xs text-slate-500 mt-0.5 leading-relaxed">{preset.description}</div>
              </button>
            ))}
          </div>

          {savedReports.length > 0 && (
            <div>
              <div className="px-5 py-3 bg-slate-50 border-t border-b border-slate-200 text-xs font-medium text-slate-600">
                Saved Workspace Reports
              </div>
              <div className="divide-y divide-slate-100">
                {savedReports.map((rep) => (
                  <div
                    key={rep.id}
                    className="flex items-center justify-between gap-2 px-5 py-3 hover:bg-slate-50"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSqlText(rep.sqlQuery);
                        setExecutedSql(rep.sqlQuery);
                      }}
                      className="text-left flex-1 min-w-0 cursor-pointer"
                    >
                      <div className="text-sm font-medium text-slate-900 truncate">{rep.title}</div>
                    </button>
                    <button
                      type="button"
                      onClick={() => void onDeleteReport(rep.id)}
                      aria-label={`Delete ${rep.title}`}
                      className="p-1.5 text-slate-400 hover:text-red-600 rounded-md cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* SQL Editor & Results Table */}
        <div className="lg:col-span-8 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200 bg-slate-50">
              <div className="text-sm font-semibold text-slate-900">SQL Incident Query Runner</div>
              <div className="flex items-center gap-2">
                {isAuthenticated && (
                  <button
                    type="button"
                    onClick={() => setSaveOpen((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    <BookmarkPlus className="w-3.5 h-3.5" />
                    Save Report
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleExportCsv}
                  disabled={result.rows.length === 0}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export CSV
                </button>
                <button
                  type="button"
                  onClick={() => setExecutedSql(sqlText)}
                  className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  Run Query
                </button>
              </div>
            </div>

            {saveOpen && (
              <div className="flex flex-wrap items-center gap-2 px-5 py-3 bg-blue-50/50 border-b border-slate-200">
                <input
                  type="text"
                  value={reportTitle}
                  maxLength={120}
                  onChange={(e) => setReportTitle(e.target.value)}
                  placeholder="Report title (e.g. High-Volume External IPs)"
                  className="flex-1 min-w-[200px] px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-blue-600"
                />
                <button
                  type="button"
                  disabled={isSaving || !reportTitle.trim()}
                  onClick={handleSave}
                  className="px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  {isSaving ? 'Saving...' : 'Confirm Save'}
                </button>
              </div>
            )}

            <div className="p-4">
              <textarea
                rows={6}
                value={sqlText}
                onChange={(e) => setSqlText(e.target.value)}
                spellCheck={false}
                aria-label="SQL query editor"
                className="w-full p-3.5 text-xs font-mono leading-relaxed text-slate-900 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
              />
              <div className="flex items-center justify-between text-xs text-slate-500 mt-2.5">
                <span>
                  {result.error
                    ? 'Query syntax error'
                    : `${result.rowCount} row(s) returned · ${result.executionMs} ms`}
                </span>
                <span className="font-mono">SELECT · WHERE · GROUP BY · ORDER BY · LIMIT</span>
              </div>
            </div>
          </div>

          {/* Results Table */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            {result.error ? (
              <div className="p-6 text-sm text-red-700 bg-red-50">{result.error}</div>
            ) : result.rows.length === 0 ? (
              <div className="p-10 text-center text-sm text-slate-500">
                Query returned 0 rows. Ingest flow logs or adjust the WHERE filter.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50">
                      {result.columns.map((col) => (
                        <th
                          key={col}
                          className="px-4 py-2.5 text-xs font-semibold text-slate-600 font-mono whitespace-nowrap"
                        >
                          {col}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {result.rows.map((row, idx) => (
                      <tr key={idx} className="hover:bg-slate-50 transition-colors">
                        {result.columns.map((col) => {
                          const val = row[col];
                          const isNumeric = typeof val === 'number';
                          return (
                            <td
                              key={col}
                              className={`px-4 py-2.5 text-xs font-mono text-slate-800 max-w-xs truncate ${
                                isNumeric ? 'text-right tabular-nums' : ''
                              }`}
                              title={String(val ?? '')}
                            >
                              {isNumeric ? val.toLocaleString() : String(val ?? '')}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
