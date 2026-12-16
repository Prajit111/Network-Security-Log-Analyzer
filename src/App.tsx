import { useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Activity,
  Code2,
  Database,
  FileSpreadsheet,
  LogIn,
  LogOut,
  Menu,
  ShieldAlert,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { auth, logOut, signInWithGoogle } from './lib/firebase';
import { analyzeFlows, parseFlowInput, SAMPLE_DATASETS } from './lib/logAnalyzer';
import {
  createWorkspaceWithCapture,
  deleteSavedSqlReport,
  deleteWorkspace,
  listWorkspaces,
  loadWorkspaceDetails,
  saveSqlReport,
  syncUserProfile,
  updateIncidentStatus,
} from './lib/firestoreStore';
import type {
  FlowLogRecord,
  IncidentRecord,
  IncidentStatus,
  SavedReportRecord,
  WorkspaceRecord,
} from './types/security';
import { OverviewView } from './components/OverviewView';
import { FlowTableView } from './components/FlowTableView';
import { SqlWorkbench } from './components/SqlWorkbench';
import { JavaSqlView } from './components/JavaSqlView';
import { IngestModal } from './components/IngestModal';

type NavTab = 'overview' | 'flows' | 'sql' | 'source';

export default function App() {
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [isLoadingWorkspace, setIsLoadingWorkspace] = useState(false);
  const [bannerError, setBannerError] = useState('');
  const [flowSearchPreset, setFlowSearchPreset] = useState('');

  const [workspaces, setWorkspaces] = useState<WorkspaceRecord[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string | null>(null);
  const [localCaptureName, setLocalCaptureName] = useState<string>('');
  const [flows, setFlows] = useState<FlowLogRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [savedReports, setSavedReports] = useState<SavedReportRecord[]>([]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      setAuthReady(true);

      if (!nextUser) {
        setWorkspaces([]);
        setActiveWorkspaceId(null);
        setSavedReports([]);
        return;
      }

      setIsLoadingWorkspace(true);
      setBannerError('');
      try {
        await syncUserProfile(nextUser);
        const list = await listWorkspaces(nextUser.uid);
        setWorkspaces(list);
        if (list.length > 0) {
          const first = list[0];
          setActiveWorkspaceId(first.id);
          const details = await loadWorkspaceDetails(nextUser.uid, first.id);
          setFlows(details.flows);
          setIncidents(details.incidents);
          setSavedReports(details.reports);
        }
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : 'Failed to load workspaces.');
      } finally {
        setIsLoadingWorkspace(false);
      }
    });

    return unsub;
  }, []);

  const handleSelectWorkspace = async (workspaceId: string) => {
    if (!user) return;
    setActiveWorkspaceId(workspaceId);
    setMobileMenuOpen(false);
    setIsLoadingWorkspace(true);
    setBannerError('');
    try {
      const details = await loadWorkspaceDetails(user.uid, workspaceId);
      setFlows(details.flows);
      setIncidents(details.incidents);
      setSavedReports(details.reports);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to load workspace details.');
    } finally {
      setIsLoadingWorkspace(false);
    }
  };

  const handleIngest = async (name: string, rawText: string) => {
    setIsSaving(true);
    setBannerError('');
    try {
      const parsed = parseFlowInput(rawText);
      if (parsed.flows.length === 0) {
        setBannerError(parsed.parseWarnings[0] ?? 'No valid flow entries could be parsed.');
        return;
      }

      const ownerId = user?.uid ?? 'local_session';
      const tempWorkspaceId = `local_${Date.now()}`;
      const analyzed = analyzeFlows(parsed.flows, ownerId, tempWorkspaceId);

      if (user) {
        const ws = await createWorkspaceWithCapture({
          uid: user.uid,
          name,
          sourceType: parsed.detectedFormat,
          flows: analyzed.analyzedFlows,
          incidents: analyzed.incidents,
          stats: analyzed.stats,
        });
        setWorkspaces((prev) => [ws, ...prev]);
        setActiveWorkspaceId(ws.id);
        setFlows(analyzed.analyzedFlows.map((f) => ({ ...f, workspaceId: ws.id })));
        setIncidents(analyzed.incidents.map((i) => ({ ...i, workspaceId: ws.id })));
        setSavedReports([]);
      } else {
        setActiveWorkspaceId(null);
        setLocalCaptureName(name);
        setFlows(analyzed.analyzedFlows);
        setIncidents(analyzed.incidents);
        setSavedReports([]);
      }
      setIngestOpen(false);
      setActiveTab('overview');
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to ingest capture.');
    } finally {
      setIsSaving(false);
    }
  };

  const handleLoadSampleNow = async () => {
    const sample = SAMPLE_DATASETS[0];
    await handleIngest(sample.name, sample.csv);
  };

  const handleUpdateIncidentStatus = async (incidentId: string, status: IncidentStatus) => {
    setIncidents((prev) =>
      prev.map((inc) => (inc.id === incidentId ? { ...inc, status } : inc)),
    );
    if (user && activeWorkspaceId) {
      try {
        await updateIncidentStatus(activeWorkspaceId, incidentId, status);
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : 'Failed to update status.');
      }
    }
  };

  const handleSaveReport = async (title: string, description: string, sqlQuery: string) => {
    if (!user || !activeWorkspaceId) return;
    try {
      const created = await saveSqlReport({
        uid: user.uid,
        workspaceId: activeWorkspaceId,
        title,
        description,
        sqlQuery,
      });
      setSavedReports((prev) => [created, ...prev]);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to save SQL report.');
    }
  };

  const handleDeleteReport = async (reportId: string) => {
    if (!user || !activeWorkspaceId) return;
    try {
      await deleteSavedSqlReport(activeWorkspaceId, reportId);
      setSavedReports((prev) => prev.filter((r) => r.id !== reportId));
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to delete SQL report.');
    }
  };

  const handleDeleteWorkspace = async (workspaceId: string) => {
    if (!user) return;
    try {
      await deleteWorkspace(workspaceId);
      const remaining = workspaces.filter((w) => w.id !== workspaceId);
      setWorkspaces(remaining);
      if (activeWorkspaceId === workspaceId) {
        if (remaining.length > 0) {
          await handleSelectWorkspace(remaining[0].id);
        } else {
          setActiveWorkspaceId(null);
          setFlows([]);
          setIncidents([]);
          setSavedReports([]);
        }
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Failed to delete workspace.');
    }
  };

  const activeWorkspace = workspaces.find((w) => w.id === activeWorkspaceId);
  const breadcrumbTitle = activeWorkspace?.name ?? (localCaptureName || 'No Capture Loaded');

  const navItems: Array<{ id: NavTab; label: string; icon: typeof Activity }> = [
    { id: 'overview', label: 'Incident Overview', icon: ShieldAlert },
    { id: 'flows', label: 'Flow Inspector', icon: Activity },
    { id: 'sql', label: 'SQL Reports', icon: Database },
    { id: 'source', label: 'Java + SQL Source', icon: Code2 },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap">
            NetSentinel
          </span>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation"
            className="p-1.5 text-slate-500 lg:hidden cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="p-3 space-y-1 border-b border-slate-200">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-sm font-medium rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Saved Workspaces */}
        <div className="flex-1 overflow-y-auto p-3 space-y-2">
          <div className="px-2 pt-1 text-xs font-medium text-slate-500">
            Saved Captures
          </div>
          {!authReady ? (
            <div className="px-2 py-3 text-xs text-slate-400">Checking session...</div>
          ) : !user ? (
            <div className="px-2 py-2 text-xs text-slate-500 leading-relaxed">
              Sign in with Google to persist captures, incident statuses, and custom SQL reports.
            </div>
          ) : workspaces.length === 0 ? (
            <div className="px-2 py-2 text-xs text-slate-500">
              No saved captures yet. Ingest a CSV or sample capture to store it.
            </div>
          ) : (
            <div className="space-y-1">
              {workspaces.map((ws) => {
                const selected = ws.id === activeWorkspaceId;
                return (
                  <div
                    key={ws.id}
                    className={`group flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-xs transition-colors ${
                      selected
                        ? 'bg-blue-50 text-blue-900 font-medium'
                        : 'text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => void handleSelectWorkspace(ws.id)}
                      className="flex-1 min-w-0 text-left cursor-pointer"
                    >
                      <div className="truncate">{ws.name}</div>
                      <div className="text-[11px] text-slate-500 font-mono tabular-nums mt-0.5">
                        {ws.totalFlows} flows · {ws.suspiciousCount} alerts
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteWorkspace(ws.id)}
                      aria-label={`Delete ${ws.name}`}
                      className="p-1 text-slate-400 hover:text-red-600 opacity-0 group-hover:opacity-100 transition-opacity cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar */}
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="p-2 text-slate-600 hover:text-slate-900 lg:hidden cursor-pointer"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 shrink-0">Captures</span>
              <span className="text-slate-400">/</span>
              <span className="font-semibold text-slate-900 truncate max-w-[260px] sm:max-w-md">
                {breadcrumbTitle}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setIngestOpen(true)}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Upload className="w-3.5 h-3.5" />
              Ingest Flow Logs
            </button>

            {authReady &&
              (user ? (
                <button
                  type="button"
                  onClick={() => void logOut()}
                  className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Sign Out
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => void signInWithGoogle()}
                  className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <LogIn className="w-3.5 h-3.5" />
                  Sign In
                </button>
              ))}
          </div>
        </header>

        {/* Main Workspace Body */}
        <main className="flex-1 p-6 max-w-[1280px] w-full mx-auto space-y-6">
          {bannerError && (
            <div className="bg-red-50 border border-red-200 rounded-xl px-4 py-3 flex items-center justify-between gap-4 text-xs text-red-800">
              <span>{bannerError}</span>
              <button
                type="button"
                onClick={() => setBannerError('')}
                aria-label="Dismiss error"
                className="text-red-600 hover:text-red-900 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {isLoadingWorkspace ? (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {[0, 1, 2, 3].map((i) => (
                  <div
                    key={i}
                    className="h-28 bg-white border border-slate-200 rounded-xl animate-pulse"
                  />
                ))}
              </div>
              <div className="h-72 bg-white border border-slate-200 rounded-xl animate-pulse" />
            </div>
          ) : activeTab === 'source' ? (
            <JavaSqlView />
          ) : flows.length === 0 ? (
            <div className="bg-white border border-slate-200 rounded-xl p-10 text-center max-w-2xl mx-auto my-8 space-y-4">
              <div className="w-11 h-11 rounded-xl bg-slate-100 text-slate-700 flex items-center justify-center mx-auto">
                <FileSpreadsheet className="w-5 h-5" />
              </div>
              <h1 className="font-display text-xl font-bold text-slate-900">
                Ready to Analyze Network Flow Logs
              </h1>
              <p className="text-sm text-slate-600 leading-relaxed max-w-lg mx-auto">
                Upload a CSV, Zeek conn.log TSV, or PCAP-derived JSON capture to detect port scans,
                suspicious protocols, and SQLi/RCE payload signatures, then query incident summaries
                with SQL.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => void handleLoadSampleNow()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 transition-colors cursor-pointer"
                >
                  Load Sample Perimeter Capture
                </button>
                <button
                  type="button"
                  onClick={() => setIngestOpen(true)}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer"
                >
                  Upload Custom Log File
                </button>
              </div>
            </div>
          ) : activeTab === 'overview' ? (
            <OverviewView
              flows={flows}
              incidents={incidents}
              onUpdateIncidentStatus={handleUpdateIncidentStatus}
              onInspectSourceIp={(ip) => {
                setFlowSearchPreset(ip);
                setActiveTab('flows');
              }}
            />
          ) : activeTab === 'flows' ? (
            <FlowTableView
              key={flowSearchPreset}
              flows={flows}
              initialSearch={flowSearchPreset}
            />
          ) : (
            <SqlWorkbench
              flows={flows}
              incidents={incidents}
              savedReports={savedReports}
              isAuthenticated={Boolean(user && activeWorkspaceId)}
              onSaveReport={handleSaveReport}
              onDeleteReport={handleDeleteReport}
            />
          )}
        </main>
      </div>

      <IngestModal
        open={ingestOpen}
        isSaving={isSaving}
        onClose={() => setIngestOpen(false)}
        onIngest={handleIngest}
      />
    </div>
  );
}
