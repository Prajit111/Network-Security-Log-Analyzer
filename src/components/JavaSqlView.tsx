import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import {
  INCIDENT_REPORTS_SQL,
  JAVA_ANALYZER_SOURCE,
  POSTGRES_SCHEMA_SQL,
} from '../lib/javaSqlArtifacts';

type ArtifactTab = 'java' | 'schema' | 'reports';

const ARTIFACT_FILES: Record<ArtifactTab, { filename: string; title: string; content: string }> = {
  java: {
    filename: 'NetworkLogAnalyzer.java',
    title: 'Java 21 + JDBC Batch Ingestor & Pattern Detector',
    content: JAVA_ANALYZER_SOURCE,
  },
  schema: {
    filename: 'schema.sql',
    title: 'PostgreSQL DDL & Incident Summary View',
    content: POSTGRES_SCHEMA_SQL,
  },
  reports: {
    filename: 'incident_reports.sql',
    title: 'Analytical SQL Incident Summary Queries',
    content: INCIDENT_REPORTS_SQL,
  },
};

export function JavaSqlView() {
  const [activeTab, setActiveTab] = useState<ArtifactTab>('java');
  const [copied, setCopied] = useState(false);

  const current = ARTIFACT_FILES[activeTab];

  const handleCopy = async () => {
    await navigator.clipboard.writeText(current.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    const blob = new Blob([current.content], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = current.filename;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
            {(Object.keys(ARTIFACT_FILES) as ArtifactTab[]).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setActiveTab(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  activeTab === tab
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {ARTIFACT_FILES[tab].filename}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy Code'}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Download {current.filename}
            </button>
          </div>
        </div>

        <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 text-xs text-slate-600">
          {current.title}
        </div>

        <pre className="p-5 text-xs font-mono leading-relaxed text-slate-800 bg-white overflow-x-auto max-h-[580px]">
          <code>{current.content}</code>
        </pre>
      </div>
    </div>
  );
}
