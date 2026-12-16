import { useState, type ChangeEvent, type DragEvent } from 'react';
import { FileUp, Upload, X } from 'lucide-react';
import { SAMPLE_DATASETS } from '../lib/logAnalyzer';

interface IngestModalProps {
  open: boolean;
  isSaving: boolean;
  onClose: () => void;
  onIngest: (name: string, rawText: string) => Promise<void>;
}

export function IngestModal({ open, isSaving, onClose, onIngest }: IngestModalProps) {
  const [captureName, setCaptureName] = useState('Perimeter Capture 2026-12-16');
  const [rawInput, setRawInput] = useState(SAMPLE_DATASETS[0].csv);
  const [dragActive, setDragActive] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  if (!open) return null;

  const handleFileRead = (file: File) => {
    setErrorMsg('');
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      if (!text.trim()) {
        setErrorMsg('Selected file is empty.');
        return;
      }
      setRawInput(text);
      const baseName = file.name.replace(/\.(csv|tsv|json|log|txt)$/i, '');
      if (baseName) setCaptureName(baseName.slice(0, 120));
    };
    reader.onerror = () => setErrorMsg('Could not read the selected file.');
    reader.readAsText(file);
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) handleFileRead(file);
  };

  const handleDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) handleFileRead(file);
  };

  const handleSubmit = async () => {
    if (!rawInput.trim()) {
      setErrorMsg('Paste CSV, Zeek TSV, or PCAP JSON flow logs before running analysis.');
      return;
    }
    setErrorMsg('');
    await onIngest(captureName.trim() || 'Untitled Flow Capture', rawInput);
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-[2px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ingest-modal-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-3xl max-h-[90vh] flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 id="ingest-modal-title" className="text-lg font-semibold text-slate-900">
              Ingest Network Flow Logs
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Supports CSV, Zeek conn.log TSV, and PCAP-derived JSON arrays
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-2 text-slate-500 hover:text-slate-900 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 overflow-y-auto">
          <div className="space-y-1.5">
            <label htmlFor="capture-name" className="block text-xs font-medium text-slate-700">
              Capture Session Name
            </label>
            <input
              id="capture-name"
              type="text"
              value={captureName}
              maxLength={140}
              onChange={(e) => setCaptureName(e.target.value)}
              placeholder="e.g. Core Firewall Egress 2026-12-16"
              className="w-full px-3.5 py-2 text-sm text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>

          <div className="space-y-2">
            <span className="block text-xs font-medium text-slate-700">
              Sample Captures
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {SAMPLE_DATASETS.map((sample) => (
                <button
                  key={sample.id}
                  type="button"
                  onClick={() => {
                    setCaptureName(sample.name);
                    setRawInput(sample.csv);
                    setErrorMsg('');
                  }}
                  className="text-left p-3.5 border border-slate-200 rounded-lg hover:border-blue-600 hover:bg-slate-50 transition-colors cursor-pointer"
                >
                  <div className="text-sm font-medium text-slate-900">{sample.name}</div>
                  <div className="text-xs text-slate-500 mt-1 line-clamp-2">{sample.description}</div>
                </button>
              ))}
            </div>
          </div>

          <label
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center gap-2 p-5 border border-dashed rounded-lg cursor-pointer transition-colors ${
              dragActive
                ? 'border-blue-600 bg-blue-50/60'
                : 'border-slate-300 bg-slate-50 hover:bg-slate-100/70'
            }`}
          >
            <FileUp className="w-5 h-5 text-slate-500" />
            <div className="text-sm text-slate-700 font-medium">
              Drop a .csv, .tsv, or .json capture file here, or click to browse
            </div>
            <input
              type="file"
              accept=".csv,.tsv,.json,.log,.txt"
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>

          <div className="space-y-1.5">
            <label htmlFor="raw-flow-input" className="block text-xs font-medium text-slate-700">
              Raw Flow Records
            </label>
            <textarea
              id="raw-flow-input"
              rows={8}
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              spellCheck={false}
              className="w-full p-3 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
            />
          </div>

          {errorMsg && (
            <div className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-3.5 py-2.5">
              {errorMsg}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-3 px-6 py-4 border-t border-slate-200 bg-slate-50">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={isSaving}
            onClick={handleSubmit}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Upload className="w-4 h-4" />
            {isSaving ? 'Analyzing & Saving...' : 'Analyze Flows'}
          </button>
        </div>
      </div>
    </div>
  );
}
