import React, { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BadgeCheck,
  Bell,
  BookOpen,
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  ClipboardCheck,
  Clock3,
  Code2,
  Download,
  ExternalLink,
  FileBarChart,
  FileText,
  Fingerprint,
  Globe2,
  Info,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  Network,
  Pause,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  Settings2,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  TerminalSquare,
  Timer,
  Wrench,
  X,
  Zap,
} from 'lucide-react';
import './styles.css';

const scanStages = [
  { label: 'Target intake', icon: Globe2 },
  { label: 'Surface mapping', icon: Radar },
  { label: 'Policy checks', icon: Shield },
  { label: 'Report assembly', icon: FileBarChart },
];

const navItems = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'recon', label: 'Reconnaissance', icon: Radar },
  { id: 'intel', label: 'Version intelligence', icon: Search },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileBarChart },
  { id: 'assistant', label: 'Assistant', icon: BrainCircuit },
];

function App() {
  const [activeView, setActiveView] = useState('overview');
  const [target, setTarget] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [scanMode, setScanMode] = useState('passive');
  const [scanState, setScanState] = useState('idle');
  const [stageIndex, setStageIndex] = useState(0);
  const [scanProgress, setScanProgress] = useState(0);
  const [findings, setFindings] = useState([]);
  const [scanResult, setScanResult] = useState(null);
  const [scanId, setScanId] = useState(null);
  const [scanError, setScanError] = useState('');
  const [scanHistory, setScanHistory] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [severityFilter, setSeverityFilter] = useState('All severities');
  const [showProfile, setShowProfile] = useState(false);
  const [showScanPanel, setShowScanPanel] = useState(false);
  const [toast, setToast] = useState('');
  const [chatMessages, setChatMessages] = useState([]);
  const [chatInput, setChatInput] = useState('');
  const [chatBusy, setChatBusy] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);

  const filteredFindings = useMemo(
    () => severityFilter === 'All severities' ? findings : findings.filter((finding) => finding.severity === severityFilter),
    [findings, severityFilter],
  );

  useEffect(() => {
    let active = true;
    fetch('/api/scans')
      .then(async (response) => {
        const data = await readApiJson(response);
        if (!response.ok) throw new Error(data.error || 'Unable to load scan history.');
        return data;
      })
      .then((data) => active && setScanHistory(data.scans || []))
      .catch(() => active && setScanHistory([]));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!scanId) return undefined;
    let active = true;
    const poll = async () => {
      try {
        const response = await fetch(`/api/scans/${scanId}`);
        const job = await readApiJson(response);
        if (!response.ok) throw new Error(job.error || `Scanner API returned ${response.status}.`);
        if (!active) return;
        setScanProgress(job.progress || 0);
        setStageIndex(stageIndexFor(job.stage));
        if (job.state === 'complete') {
          setScanState('complete');
          setScanResult(job.result);
          setFindings(job.result?.findings || []);
          setScanId(null);
          const observed = job.result?.summary?.findings || 0;
          setToast(`Scan complete. ${observed} ${observed === 1 ? 'finding' : 'findings'} observed.`);
          const historyResponse = await fetch('/api/scans');
          if (historyResponse.ok) setScanHistory((await readApiJson(historyResponse)).scans || []);
        } else if (job.state === 'error') {
          setScanState('error');
          setScanError(job.error || 'The scan failed before a result was assembled.');
          setScanId(null);
        }
      } catch (error) {
        if (active) {
          setScanState('error');
          setScanError(error.message);
          setScanId(null);
        }
      }
    };
    poll();
    const interval = window.setInterval(poll, 650);
    return () => { active = false; window.clearInterval(interval); };
  }, [scanId]);

  useEffect(() => {
    if (!toast) return undefined;
    const timeout = window.setTimeout(() => setToast(''), 3600);
    return () => window.clearTimeout(timeout);
  }, [toast]);

  const startScan = async () => {
    if (!authorized || !target.trim() || scanState === 'scanning') return;
    setScanState('scanning');
    setStageIndex(0);
    setScanProgress(0);
    setScanError('');
    setScanResult(null);
    setFindings([]);
    setSelectedFinding(null);
    setActiveView('recon');
    setShowScanPanel(false);
    try {
      const response = await fetch('/api/scans', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target, authorized, mode: scanMode }) });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.error || 'The scan could not be started.');
      setScanId(data.id);
    } catch (error) {
      setScanState('error');
      setScanError(error.message);
    }
  };

  const resetScan = () => {
    setScanState('idle');
    setScanProgress(0);
    setStageIndex(0);
    setScanError('');
    setScanResult(null);
    setFindings([]);
    setSelectedFinding(null);
  };

  const generateReport = (scan = scanResult) => {
    if (!scan) {
      setToast('Run a real scan before exporting a report.');
      return;
    }
    const report = { product: 'Argus', ...scan };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const href = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = href;
    link.download = `argus-report-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(href);
    setToast('Report package downloaded.');
  };

  const askAssistant = async (question) => {
    const text = String(question || '').trim();
    if (!text || chatBusy) return;
    setChatBusy(true);
    setChatInput('');
    setChatMessages((prev) => [...prev, { role: 'user', text }]);
    try {
      const response = await fetch('/api/ai/ask', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ question: text }) });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.error || 'The assistant could not answer.');
      setChatMessages((prev) => [...prev, { role: 'assistant', text: data.answer }]);
    } catch (error) {
      setChatMessages((prev) => [...prev, { role: 'assistant', text: error.message, error: true }]);
    } finally {
      setChatBusy(false);
    }
  };

  const analyzeAi = async () => {
    if (!scanResult?.id || aiBusy) return;
    setAiBusy(true);
    try {
      const response = await fetch(`/api/ai/analyze/${scanResult.id}`, { method: 'POST' });
      const data = await readApiJson(response);
      if (!response.ok) throw new Error(data.error || 'AI analysis failed.');
      setScanResult((prev) => (prev ? { ...prev, ai: data.ai } : prev));
    } catch (error) {
      setToast(error.message);
    } finally {
      setAiBusy(false);
    }
  };

  const showView = (view) => {
    setActiveView(view);
    setSelectedFinding(null);
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-mark"><Shield size={17} strokeWidth={2.4} /></div>
          <div>
            <div className="brand-name">argus</div>
            <div className="brand-subtitle">surface / v1.1.0</div>
          </div>
        </div>

        <div className="workspace-switcher">
          <div className="workspace-icon">N</div>
          <div className="workspace-copy">
            <span className="micro-label">workspace</span>
            <strong>Authorized workspace</strong>
          </div>
          <ChevronDown size={15} />
        </div>

        <div className="sidebar-section-label">Command center</div>
        <nav className="nav-list" aria-label="Primary navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button key={item.id} className={`nav-item ${activeView === item.id ? 'active' : ''}`} onClick={() => showView(item.id)}>
                <Icon size={17} />
                <span>{item.label}</span>
                {item.count && <span className="nav-count">{item.count}</span>}
                {activeView === item.id && <span className="active-pip" />}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-section-label workspace-label">Workspace</div>
        <nav className="nav-list">
          <button className={`nav-item ${activeView === 'assets' ? 'active' : ''}`} onClick={() => showView('assets')}><Globe2 size={17} /><span>Assets</span></button>
          <button className={`nav-item ${activeView === 'policy' ? 'active' : ''}`} onClick={() => showView('policy')}><BookOpen size={17} /><span>Policy library</span></button>
          <button className={`nav-item ${activeView === 'settings' ? 'active' : ''}`} onClick={() => showView('settings')}><Settings2 size={17} /><span>Settings</span></button>
        </nav>

        <div className="sidebar-spacer" />
        <div className="scan-guard">
          <div className="guard-icon"><LockKeyhole size={16} /></div>
          <div>
            <strong>Scan guard on</strong>
            <p>Controlled active checks</p>
          </div>
          <div className="status-dot" />
        </div>
        <div className="user-card">
          <div className="avatar avatar-amber">AK</div>
          <div className="user-details"><strong>Local operator</strong><span>Authorized scanner</span></div>
          <button className="icon-button subtle" aria-label="Open profile" onClick={() => setShowProfile(!showProfile)}><MoreDots /></button>
        </div>
        {showProfile && <div className="profile-popover"><span className="micro-label">runtime identity</span><strong>local operator</strong><button onClick={() => setShowProfile(false)}>Close</button></div>}
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb"><span>Workspace</span><ChevronRight size={13} /><strong>{activeView === 'overview' ? 'Overview' : navItems.find((item) => item.id === activeView)?.label || { assets: 'Assets', policy: 'Policy library', settings: 'Settings' }[activeView]}</strong></div>
          <div className="topbar-actions">
            <div className="live-status"><span className="status-dot" />All systems operational</div>
            <button className="icon-button" aria-label="Notifications" onClick={() => setToast('No new alerts. You are up to date.')}><Bell size={18} /><span className="notification-dot" /></button>
            <button className="run-button" onClick={() => setShowScanPanel(true)}><Plus size={16} /> New scan</button>
          </div>
        </header>

        <div className="content-wrap">
          {activeView === 'overview' && (
            <OverviewView
              target={target}
              setTarget={setTarget}
                authorized={authorized}
                setAuthorized={setAuthorized}
                scanMode={scanMode}
                setScanMode={setScanMode}
              scanState={scanState}
              scanProgress={scanProgress}
              stageIndex={stageIndex}
              startScan={startScan}
              resetScan={resetScan}
                findings={findings}
                scanResult={scanResult}
                scanHistory={scanHistory}
                scanError={scanError}
              setSelectedFinding={setSelectedFinding}
              setActiveView={setActiveView}
              generateReport={generateReport}
              setToast={setToast}
            />
          )}
          {activeView === 'recon' && (
            <ReconView
              target={target}
              scanState={scanState}
              scanProgress={scanProgress}
              stageIndex={stageIndex}
              scanMode={scanMode}
              startScan={startScan}
              resetScan={resetScan}
          setShowScanPanel={setShowScanPanel}
              setToast={setToast}
              scanResult={scanResult}
              scanError={scanError}
            />
          )}
          {activeView === 'findings' && (
            <FindingsView
              findings={filteredFindings}
              allFindings={findings}
              severityFilter={severityFilter}
              setSeverityFilter={setSeverityFilter}
              selectedFinding={selectedFinding}
              setSelectedFinding={setSelectedFinding}
              generateReport={generateReport}
              ai={scanResult?.ai}
              onAnalyze={analyzeAi}
              aiBusy={aiBusy}
            />
          )}
          {activeView === 'intel' && <ThreatIntelView scanResult={scanResult} setShowScanPanel={setShowScanPanel} setToast={setToast} />}
          {activeView === 'reports' && <ReportsView generateReport={generateReport} setToast={setToast} scanResult={scanResult} scanHistory={scanHistory} onAnalyze={analyzeAi} aiBusy={aiBusy} />}
          {activeView === 'assistant' && <AssistantView messages={chatMessages} input={chatInput} setInput={setChatInput} busy={chatBusy} onAsk={askAssistant} scanResult={scanResult} />}
          {activeView === 'assets' && <AssetsView scanHistory={scanHistory} />}
          {activeView === 'policy' && <PolicyView />}
          {activeView === 'settings' && <SettingsView />}
        </div>
      </main>

      {showScanPanel && (
        <ScanPanel
          target={target}
          setTarget={setTarget}
          authorized={authorized}
          setAuthorized={setAuthorized}
          scanMode={scanMode}
          setScanMode={setScanMode}
          onStart={startScan}
          onClose={() => setShowScanPanel(false)}
        />
      )}
      {selectedFinding && (
        <FindingDrawer finding={selectedFinding} ai={scanResult?.ai} onClose={() => setSelectedFinding(null)} />
      )}
      {toast && <div className="toast"><BadgeCheck size={17} /><span>{toast}</span><button onClick={() => setToast('')} aria-label="Dismiss notification"><X size={14} /></button></div>}
    </div>
  );
}

function OverviewView({ target, setTarget, authorized, setAuthorized, scanMode, setScanMode, scanState, scanProgress, stageIndex, startScan, resetScan, findings, scanResult, scanHistory, scanError, setSelectedFinding, setActiveView, generateReport, setToast }) {
  const posture = scanResult?.posture?.score ?? 0;
  const lastScan = scanResult ? formatDuration(scanResult.durationMs) : '—';
  return (
    <>
      <section className="page-heading intro-reveal">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> {new Date().toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' })}</div>
          <h1>See the surface.<br /><em>Close the gaps.</em></h1>
          <p className="heading-copy">A quiet, continuous view of the web assets your team owns. Map exposure, validate controls, and turn signals into fixes.</p>
        </div>
        <div className="heading-aside"><div className="radar-orbit"><span className="orbit-ring ring-one" /><span className="orbit-ring ring-two" /><span className="radar-sweep" /><span className="radar-core"><Radar size={18} /></span></div><span>surface monitor<br /><strong>live</strong></span></div>
      </section>

      <section className="metrics-row intro-reveal delay-one">
        <Metric label="Risk posture" value={scanResult?.posture?.grade || '—'} detail={scanResult ? `${posture}/100 observed` : 'run a scan first'} tone="amber" icon={Activity} />
        <Metric label="Known findings" value={String(findings.length).padStart(2, '0')} detail={findings.length ? `${findings.filter((finding) => finding.severity === 'High').length} high priority` : 'no result yet'} tone="red" icon={ShieldAlert} />
        <Metric label="Routes mapped" value={scanResult ? String(scanResult.summary.routes).padStart(2, '0') : '—'} detail={scanResult ? `${scanResult.summary.linkedRoutes} linked routes` : 'no target scanned'} tone="blue" icon={Globe2} />
        <Metric label="Last scan" value={scanResult ? formatTime(scanResult.scannedAt) : '—'} detail={scanResult ? `${lastScan} duration` : 'no completed scan'} tone="neutral" icon={Clock3} />
      </section>

      <section className="scan-hero intro-reveal delay-two">
        <div className="scan-hero-main">
          <div className="section-kicker"><span className="kicker-number">01</span><span>Start with a target</span><span className="kicker-rule" /></div>
          <h2>What should we<br /><span>look at next?</span></h2>
           <p>Enter an authorized URL to begin a surface scan. We’ll map public routes, inspect response controls, and fingerprint exposed components.</p>
          <div className="target-input-wrap">
            <Globe2 size={18} /><input aria-label="Target URL" value={target} onChange={(event) => setTarget(event.target.value)} placeholder="https://your-domain.com" />{target && <span className="input-valid"><BadgeCheck size={15} /> URL entered</span>}
          </div>
          <label className="authorization-check"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} /><span className="custom-checkbox">{authorized && <Check size={13} />}</span><span>I have authorization to scan this target</span><CircleHelp size={14} /></label>
          <div className="scan-mode-picker"><span className="micro-label">scan mode</span><button className={scanMode === 'passive' ? 'selected' : ''} onClick={() => setScanMode('passive')}><Shield size={13} /> Passive</button><button className={scanMode === 'active' ? 'selected active' : ''} onClick={() => setScanMode('active')}><Zap size={13} /> Controlled active</button>{scanMode === 'active' && <span className="mode-warning">GET / HEAD / OPTIONS only</span>}</div>
           <div className="scan-actions"><button className="primary-cta" onClick={startScan} disabled={!authorized || !target.trim() || scanState === 'scanning'}>{scanState === 'scanning' ? <><RefreshCw className="spin" size={17} /> Scanning surface…</> : <><Play size={16} fill="currentColor" /> Run {scanMode === 'active' ? 'active validation' : 'safe scan'}</>}</button><button className="text-button" onClick={() => setToast('Scan guide opened. Passive checks cover routes, headers, cookies, TLS, ports, and public component signatures. Controlled active mode adds bounded HEAD, OPTIONS, and CORS checks.')}>How it works <ArrowUpRight size={14} /></button></div>
          {scanState === 'scanning' && <ScanProgress progress={scanProgress} stageIndex={stageIndex} />}
          {scanState === 'complete' && <div className="scan-complete"><div className="complete-check"><Check size={14} /></div><div><strong>Scan complete</strong><span>{scanResult?.summary.routes || 0} routes mapped · {findings.length} findings observed</span></div><button className="text-button" onClick={() => setActiveView('findings')}>Review findings <ArrowUpRight size={14} /></button></div>}
          {scanState === 'error' && <div className="scan-error"><AlertTriangle size={15} /><span>{scanError}</span><button onClick={resetScan}><X size={14} /></button></div>}
        </div>
        <div className="scan-hero-visual">
          <div className="visual-grid" />
          <div className="visual-orbit orbit-large" /><div className="visual-orbit orbit-medium" /><div className="visual-orbit orbit-small" />
          <div className="visual-node node-a"><span />TLS</div><div className="visual-node node-b"><span />DNS</div><div className="visual-node node-c"><span />HTTP</div><div className="visual-node node-d"><span />EDGE</div>
          <div className="visual-center"><Radar size={27} /><span>surface<br />map</span></div>
          <div className="visual-coordinate">live target<br />surface map</div>
          <div className="visual-caption"><span className="status-dot" /> listening for signals</div>
        </div>
      </section>

      <section className="dashboard-grid intro-reveal delay-three">
        <div className="panel recent-panel">
          <PanelHeader title="Recent scans" meta="view all" onClick={() => setActiveView('recon')} icon={Radar} />
          <div className="scan-list">{scanHistory.length ? scanHistory.map((scan) => <RecentScan key={scan.id} {...scan} />) : <div className="empty-scan-list"><Radar size={18} /><strong>No completed scans yet</strong><span>Run a scan to create the first evidence package.</span></div>}</div>
        </div>
        <div className="panel posture-panel">
          <PanelHeader title="Risk posture" meta="last 30 days" icon={Activity} />
          <div className="posture-visual"><div className="posture-score"><strong>{scanResult ? posture : '—'}</strong><span>{scanResult ? '/ 100' : 'awaiting scan'}</span></div><div className="score-ring"><svg viewBox="0 0 120 120"><circle className="ring-track" cx="60" cy="60" r="49" /><circle className="ring-progress" cx="60" cy="60" r="49" style={{ strokeDashoffset: scanResult ? 308 - (308 * posture) / 100 : 308 }} /></svg><Shield size={18} /></div></div>
          <div className="posture-footer"><span><i className={`legend-dot ${scanResult ? 'amber-dot' : 'blue-dot'}`} /> {scanResult ? 'Observed posture' : 'No result yet'}</span><span>{scanResult ? `${scanResult.summary.findings} findings` : '—'} <small>{scanResult ? 'this scan' : ''}</small></span></div>
        </div>
      </section>

      <section className="panel findings-panel intro-reveal delay-three">
        <PanelHeader title="Priority findings" meta={`${findings.length} total`} onClick={() => setActiveView('findings')} icon={ShieldAlert} />
        <div className="finding-table"><div className="table-head"><span>Finding</span><span>Severity</span><span>Asset</span><span>Detected</span><span /></div>{findings.slice(0, 3).map((finding) => <button className="finding-row" key={finding.id} onClick={() => setSelectedFinding(finding)}><span className="finding-title"><span className={`severity-pip ${finding.severity.toLowerCase()}`} /><strong>{finding.title}</strong><small>{finding.id} · {finding.category}</small></span><span><SeverityBadge severity={finding.severity} /></span><span className="asset-cell"><Globe2 size={13} />{finding.host}</span><span className="detected-cell">{scanResult ? formatTime(scanResult.scannedAt) : '—'}</span><ChevronRight size={16} /></button>)}{!findings.length && <div className="empty-state"><ClipboardCheck size={22} /><strong>No findings yet</strong><span>Run a real scan to populate this queue with observed signals.</span></div>}</div>
      </section>

      <section className="bottom-note intro-reveal delay-three"><Zap size={16} /><p><strong>Argus note</strong> Keep the signal clean. Every result is evidence-backed, scoped to the target, and paired with a practical remediation path.</p><button onClick={() => generateReport()}>Export snapshot <Download size={14} /></button></section>
    </>
  );
}

function ReconView({ target, scanState, scanProgress, stageIndex, scanMode, startScan, resetScan, setShowScanPanel, setToast, scanResult, scanError }) {
  const summary = scanResult?.summary;
  const routes = scanResult?.routes || [];
  const services = scanResult?.services || [];
  const [diff, setDiff] = useState(null);
  useEffect(() => {
    if (!scanResult?.id) { setDiff(null); return undefined; }
    let active = true;
    fetch(`/api/scans/${scanResult.id}/diff`)
      .then(async (response) => {
        const data = await response.json();
        if (active) setDiff(response.ok ? data : null);
      })
      .catch(() => { if (active) setDiff(null); });
    return () => { active = false; };
  }, [scanResult?.id]);
  const subdomains = scanResult?.subdomains || { discovered: [], note: '' };
  return (
    <>
      <PageTitle eyebrow="reconnaissance / live target map" title="Read the surface before you touch it." description="The result below is fetched from the target you supplied. Argus follows a bounded depth-2 same-origin crawl, checks certificate-transparency subdomains, and probes fixed web ports without authentication or exploit payloads." action={<button className="run-button" onClick={() => setShowScanPanel(true)}><Plus size={16} /> New scan</button>} />
      <div className="recon-target-bar"><div className="target-summary"><div className="site-favicon"><Globe2 size={18} /></div><div><span className="micro-label">current target</span><strong>{target || 'No target selected'}</strong></div><span className="target-badge"><span className={`status-dot ${scanResult ? '' : 'pending-dot'}`} /> {scanResult ? 'scanned' : 'not scanned'}</span></div><div className="recon-actions">{scanState === 'scanning' ? <span className="scanning-label"><RefreshCw className="spin" size={15} /> {scanProgress}% mapping</span> : scanResult ? <span className="last-scan-label"><Clock3 size={14} /> {formatTime(scanResult.scannedAt)}</span> : <span className="last-scan-label"><Clock3 size={14} /> Awaiting first scan</span>}{scanState === 'complete' && <button className="outline-button" onClick={resetScan}><RefreshCw size={14} /> Reset</button>}</div></div>
      {scanState === 'scanning' ? <section className="recon-scanning panel"><ScanProgress progress={scanProgress} stageIndex={stageIndex} large /><div className="scanning-log"><div className="log-header"><TerminalSquare size={15} /> live scan log <span>authorized {scanMode === 'active' ? 'controlled active' : 'passive'} mode</span></div><div className="log-lines"><div><span>live</span> fetching {target || 'target'}</div><div><span>live</span> crawling same-origin pages to bounded depth</div><div><span>live</span> inspecting headers, cookies, forms, scripts, and TLS posture</div><div className="log-active"><span>live</span> checking expanded fixed web service ports <i /></div></div></div></section> : scanState === 'error' ? <section className="recon-scanning panel scan-error-block"><AlertTriangle size={22} /><strong>Scan could not be completed</strong><p>{scanError}</p><button className="primary-cta" onClick={() => setShowScanPanel(true)}><RefreshCw size={15} /> Try again</button></section> : scanResult ? <><section className="recon-overview-grid"><div className="panel recon-score-card"><div className="panel-title-row"><span>Observed surface score</span><Info size={14} /></div><div className="big-score">{scanResult.posture.score}<span>/100</span></div><div className="score-bar"><i style={{ width: `${scanResult.posture.score}%` }} /></div><p>{summary.findings ? `${summary.findings} evidence-backed signals were observed across the live response surface.` : 'No findings were observed by the configured checks.'}</p><div className="score-breakdown"><span><i className="green-dot" /> Routes <strong>{summary.routes}</strong></span><span><i className="blue-dot" /> Services <strong>{summary.services}</strong></span><span><i className="amber-dot" /> Findings <strong>{summary.findings}</strong></span></div></div><div className="panel exposure-card"><div className="panel-title-row"><span>Observed exposure</span><span className="panel-meta">live result</span></div><div className="exposure-stats"><div><strong>{summary.routes}</strong><span>mapped routes</span></div><div><strong>{summary.linkedRoutes}</strong><span>discovered links</span></div><div><strong>{summary.subdomains}</strong><span>subdomains found</span></div></div><div className="route-strip"><span className="route-label">route sample</span>{routes.slice(0, 7).map((route) => <code key={`${route.path}-${route.status}`}>{route.path}</code>)}</div></div></section>{diff && <section className="panel diff-panel"><div className="panel-title-row"><span><Activity size={14} /> Change since previous scan</span><span className="panel-meta">{formatTime(diff.comparedTo.scannedAt)} → {formatTime(diff.current.scannedAt)}</span></div><div className="diff-summary"><span className={`diff-score ${diff.scoreDelta >= 0 ? 'up' : 'down'}`}>{diff.scoreDelta >= 0 ? '+' : ''}{diff.scoreDelta}</span><span>score {diff.comparedTo.score} → {diff.current.score}</span><strong>{diff.added.length} new</strong><strong>{diff.removed.length} resolved</strong></div>{(diff.added.length || diff.removed.length) ? <div className="diff-lists">{diff.added.slice(0, 5).map((f) => <div className="diff-item added" key={f.id}><strong>{f.title}</strong><span>{f.severity} · new</span></div>)}{diff.removed.slice(0, 5).map((f) => <div className="diff-item removed" key={f.id}><strong>{f.title}</strong><span>resolved</span></div>)}</div> : <p className="ai-note">No finding changed between the two scans.</p>}</section>}<section className="panel services-panel"><PanelHeader title="Reachable web services" meta="12 fixed probes · no auth" icon={Network} /><div className="service-table"><div className="table-head"><span>Port</span><span>Service</span><span>Observed response</span><span>Disposition</span><span /></div>{services.map((item) => <div className="service-row" key={item.port}><span className="port-number">{item.port}</span><span className="service-name"><span className={`service-status ${item.status !== 'reachable' ? 'closed' : ''}`} />{item.service}</span><span className="service-version">{item.status === 'reachable' ? `${item.statusCode} ${item.server || 'no server header'}` : 'No HTTP response'}</span><span><span className={`disposition ${item.status !== 'reachable' ? 'closed' : ''}`}>{item.status}</span></span><ChevronRight size={15} /></div>)}</div></section><section className="panel services-panel"><PanelHeader title="Subdomains observed" meta={`${subdomains.discovered.length} names`} icon={Globe2} /><div className="subdomain-list">{subdomains.discovered.length ? subdomains.discovered.map((item) => <div className="subdomain-row" key={item.host}><span className={`service-status ${item.status === 'reachable' ? '' : 'closed'}`} /><strong>{item.host}</strong><span>{item.status}{item.statusCode ? ` · ${item.statusCode}` : ''}</span></div>) : <div className="empty-state"><Globe2 size={20} /><strong>{subdomains.queried ? 'No certificate-transparency subdomains found' : 'No certificate-transparency subdomains returned'}</strong><span>{subdomains.note}</span></div>}</div></section><section className="panel services-panel"><PanelHeader title="Technologies observed" meta={`${scanResult.technologies.length} signatures`} icon={Code2} /><div className="technology-list">{scanResult.technologies.length ? scanResult.technologies.map((technology) => <div className="technology-row" key={`${technology.name}-${technology.evidence}`}><strong>{technology.name}</strong><span>{technology.evidence}</span></div>) : <div className="empty-state"><Fingerprint size={20} /><strong>No public technology signatures detected</strong><span>That is a result, not a guess.</span></div>}</div></section></> : <section className="recon-scanning panel empty-recon"><Radar size={25} /><strong>No live result yet</strong><p>Start a scan to populate this view from the active target.</p><button className="primary-cta" onClick={() => setShowScanPanel(true)}><Play size={15} fill="currentColor" /> Start a scan</button></section>}
      {scanResult?.mode === 'active' && <section className="panel active-check-panel"><PanelHeader title="Controlled active validation" meta={`${scanResult.activeChecks?.requests?.length || 0} requests`} icon={Zap} /><div className="active-check-summary"><div><strong>{scanResult.activeChecks?.requests?.length || 0}</strong><span>safe requests issued</span></div><div><strong>{scanResult.activeChecks?.findings?.length || 0}</strong><span>active signals</span></div><div><strong>0</strong><span>payloads sent</span></div></div><div className="active-request-list">{(scanResult.activeChecks?.requests || []).slice(0, 8).map((request, index) => <div key={`${request.method}-${request.path}-${index}`}><span className="active-method">{request.method}</span><code>{request.path}</code><span className={request.status === 'unreachable' ? 'request-failed' : 'request-ok'}>{request.status}</span></div>)}</div></section>}
      <div className="recon-footnote"><LockKeyhole size={15} /><span>Authorization boundary: <strong>{scanResult?.mode === 'active' ? 'controlled active mode' : 'passive checks only'}</strong>. Active mode is limited to GET, HEAD, and OPTIONS on the supplied origin; no authentication, brute force, destructive methods, or exploit payloads.</span><button onClick={() => setToast('The scanner enforces a fixed active request budget and records each safe request in the report.')}>View methodology <ArrowUpRight size={14} /></button></div>
    </>
  );
}

function ThreatIntelView({ scanResult, setShowScanPanel, setToast }) {
  const intelligence = scanResult?.vulnerabilityIntelligence;
  const matches = intelligence?.sources?.flatMap((source) => source.matches.map((match) => ({ ...match, sourceStatus: source.status }))) || [];
  return (
    <>
      <PageTitle eyebrow="version intelligence / advisory checks" title="Know what the banner implies." description="Compare the server version observed on the live target with current public advisory indexes. Matches are references for defensive triage, not proof of exploitability." action={<button className="run-button" onClick={() => setShowScanPanel(true)}><Plus size={16} /> New scan</button>} />
      {!scanResult ? <section className="intel-empty panel"><Search size={26} /><h2>No live server signature yet.</h2><p>Run a real scan first. Version intelligence only appears when the scanner has observed a target response.</p><button className="primary-cta" onClick={() => setShowScanPanel(true)}><Play size={15} fill="currentColor" /> Start a scan</button></section> : <>
        <section className="intel-overview-grid"><div className="panel server-signature-card"><div className="panel-title-row"><span>Observed server signature</span><Fingerprint size={14} /></div><div className="server-signature"><div className="server-signal-icon"><Server size={21} /></div><div><span className="micro-label">live response header</span><strong>{intelligence?.observedServer ? `${intelligence.observedServer.product}${intelligence.observedServer.version ? ` ${intelligence.observedServer.version}` : ''}` : 'No Server header observed'}</strong><small>{intelligence?.observedServer?.raw || 'The origin did not disclose a server banner.'}</small></div></div><div className="signature-confidence"><span><i className={`legend-dot ${intelligence?.observedServer?.version ? 'amber-dot' : 'blue-dot'}`} /> {intelligence?.observedServer?.version ? 'Version exposed' : 'Version not exposed'}</span><span>source: HTTP response</span></div></div><div className="panel intel-score-card"><div className="panel-title-row"><span>Advisory status</span><span className={`intel-status ${intelligence?.status === 'matches-found' ? 'warning' : 'ready'}`}>{intelligence?.status === 'matches-found' ? 'Review required' : intelligence?.status === 'needs-api-key' ? 'Needs setup' : 'Checked'}</span></div><div className="intel-number">{intelligence?.advisoryCount || 0}<span>references</span></div><p>{intelligence?.status === 'matches-found' ? 'Public database references matched the observed product/version string. Confirm the exact installed build before treating a match as applicable.' : intelligence?.status === 'version-not-exposed' ? 'No version-level comparison was possible because the target hid its server version.' : 'No matching public references were returned by the configured sources.'}</p><div className="intel-note"><LockKeyhole size={14} /> References are metadata only. No exploit code is fetched or executed.</div></div></section>
        <section className="panel source-panel"><PanelHeader title="Advisory sources" meta={`${intelligence?.sources?.length || 0} sources`} icon={Globe2} /><div className="source-grid">{(intelligence?.sources || []).map((source) => <div className="source-card" key={source.name}><div className="source-card-top"><div className="source-logo">{source.name === 'VulDB' ? 'V' : 'E'}</div><div><strong>{source.name}</strong><span>{source.status.replaceAll('-', ' ')}</span></div><a href={source.url} target="_blank" rel="noreferrer" aria-label={`Open ${source.name}`}><ExternalLink size={14} /></a></div><p>{source.note}</p>{source.query && <code>query: {source.query}</code>}<div className="source-card-footer"><span><i className={`source-dot ${source.matches.length ? 'has-matches' : ''}`} /> {source.matches.length} match{source.matches.length === 1 ? '' : 'es'}</span><a href={source.url} target="_blank" rel="noreferrer">Open source <ArrowUpRight size={12} /></a></div></div>)}</div></section>
        <section className="panel advisory-panel"><PanelHeader title="Active vulnerability references" meta={`${matches.length} returned`} icon={ShieldAlert} />{matches.length ? <div className="advisory-list">{matches.map((match) => <div className="advisory-row" key={`${match.source}-${match.id}-${match.title}`}><div className="advisory-marker"><AlertTriangle size={15} /></div><div className="advisory-copy"><strong>{match.title}</strong><span>{match.source}{formatCves(match.cve)}{match.published ? ` · published ${match.published}` : match.advisoryDate ? ` · advisory ${match.advisoryDate}` : ''}</span></div><div className="advisory-risk">{match.risk || match.type || 'reference'} </div><a className="advisory-link" href={match.url} target="_blank" rel="noreferrer">View record <ExternalLink size={13} /></a></div>)}</div> : <div className="intel-no-matches"><BadgeCheck size={20} /><strong>No public version matches returned</strong><span>This means no match was returned for the observed signature. It is not a guarantee that the software is vulnerability-free.</span></div>}</section>
        <section className="intel-remediation"><Wrench size={17} /><div><span className="micro-label">recommended next step</span><strong>{intelligence?.fix}</strong><p>Confirm the exact server build from deployment inventory, review the linked advisory record, apply the vendor-supported patch or upgrade, and run Argus again to verify the banner and controls.</p></div><button className="text-button" onClick={() => setToast('Version match guidance is intentionally conservative: confirm the build internally before patching production.')}>Why this matters <Info size={14} /></button></section>
      </>}
    </>
  );
}

function FindingsView({ findings, allFindings, severityFilter, setSeverityFilter, selectedFinding, setSelectedFinding, generateReport, ai, onAnalyze, aiBusy }) {
  const count = (severity) => allFindings.filter((finding) => finding.severity === severity).length;
  const reviewById = new Map((ai?.review || []).map((r) => [r.id, r]));
  const triage = ai?.triage || [];
  return (
    <>
      <PageTitle eyebrow="findings / triage queue" title="Signals that deserve a closer look." description="Evidence-backed findings sorted by impact. Open a signal to see what was observed and how to close it." action={<button className="outline-button" onClick={() => generateReport()}><Download size={15} /> Export report</button>} />
      {ai && <section className="panel ai-panel"><div className="panel-title-row"><span><Sparkles size={14} /> AI triage</span><span className="panel-meta">{ai.status === 'ok' ? 'advisory · observed evidence only' : ai.status}</span></div>{ai.summary && <p className="ai-summary">{ai.summary}</p>}{triage.length > 0 && <div className="ai-triage">{triage.map((t) => <div className="ai-triage-row" key={t.id}><span className={`ai-priority ${t.priority}`}>{t.priority}</span><strong>{t.id}</strong><span className="ai-why">{t.why}</span><span className="ai-fix">{t.fix}</span></div>)}</div>}<p className="ai-note">{ai.note}</p><button className="outline-button" onClick={onAnalyze} disabled={aiBusy}>{aiBusy ? 'Analyzing…' : ai.status === 'ok' ? 'Re-run AI analysis' : 'Analyze with AI'}</button></section>}
      <div className="findings-toolbar"><div className="finding-summary"><strong>{allFindings.length}</strong><span>{allFindings.length === 1 ? 'observed finding' : 'observed findings'}</span><span className="summary-divider" /><span><i className="severity-pip high" /> {count('High')} high</span><span><i className="severity-pip medium" /> {count('Medium')} medium</span><span><i className="severity-pip low" /> {count('Low')} low</span></div><div className="toolbar-actions"><div className="filter-select"><SlidersHorizontal size={14} /><select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option>All severities</option><option>High</option><option>Medium</option><option>Low</option></select><ChevronDown size={14} /></div><button className="icon-button" aria-label="Search findings"><Search size={16} /></button></div></div>
      <section className="findings-layout"><div className="panel full-findings-panel"><div className="table-head"><span>Finding</span><span>Severity</span><span>Score</span><span>Asset / path</span><span>Technique</span><span /></div>{findings.map((finding) => <button className={`full-finding-row ${selectedFinding?.id === finding.id ? 'selected' : ''}`} key={finding.id} onClick={() => setSelectedFinding(finding)}><span className="finding-title"><span className={`severity-pip ${finding.severity.toLowerCase()}`} /><strong>{finding.title}</strong><small>{finding.id} · observed by live scan</small>{reviewById.get(finding.id)?.likelyFalsePositive && <small className="fp-flag">likely false positive</small>}</span><SeverityBadge severity={finding.severity} /><span className="numeric-score">{finding.score.toFixed(1)}</span><span className="path-cell"><strong>{finding.host}</strong><small>{finding.path}</small></span><span className="technique-cell">{finding.technique}</span><ChevronRight size={16} /></button>)}{findings.length === 0 && <div className="empty-state"><ClipboardCheck size={22} /><strong>{allFindings.length ? 'Nothing matches this filter' : 'No findings from a live scan yet'}</strong><span>{allFindings.length ? 'Try another severity to see the observed queue.' : 'Run a target scan to populate evidence-backed findings.'}</span></div>}</div><aside className="finding-guide panel"><div className="guide-icon"><BrainCircuit size={19} /></div><span className="micro-label">safe triage guide</span><h3>Validate the signal,<br />then make the fix.</h3><p>Each finding keeps the observed evidence close to remediation. Validation guidance is intentionally non-destructive and does not generate exploit payloads.</p><div className="guide-steps"><span><i>01</i> Confirm the evidence</span><span><i>02</i> Patch the control</span><span><i>03</i> Re-scan the surface</span></div></aside></section>
      {selectedFinding && <div className="selected-finding-note"><span>Selected</span><strong>{selectedFinding.id}</strong><span>{selectedFinding.title}</span><button onClick={() => setSelectedFinding(null)}><X size={14} /></button></div>}
    </>
  );
}

function ReportsView({ generateReport, setToast, scanResult, scanHistory, onAnalyze, aiBusy }) {
  const hasResult = Boolean(scanResult);
  return (
    <>
      <PageTitle eyebrow="reports / evidence packages" title="Make the signal shareable." description="Generate a compact record of scope, evidence, severity, and remediation from the live scan result currently loaded in this workspace." action={<button className="run-button" disabled={!hasResult} onClick={() => generateReport()}><Download size={16} /> Generate report</button>} />
      {scanResult?.ai && <section className="panel ai-panel"><div className="panel-title-row"><span><Sparkles size={14} /> Executive summary</span><span className="panel-meta">{scanResult.ai.status === 'ok' ? 'AI-generated · advisory' : scanResult.ai.status}</span></div>{scanResult.ai.summary ? <p className="ai-summary">{scanResult.ai.summary}</p> : <p className="ai-note">{scanResult.ai.note}</p>}<button className="outline-button" onClick={onAnalyze} disabled={aiBusy}>{aiBusy ? 'Analyzing…' : scanResult.ai.status === 'ok' ? 'Re-run AI analysis' : 'Analyze with AI'}</button></section>}
      {hasResult ? <section className="report-hero panel"><div className="report-hero-copy"><div className="report-file-icon"><FileText size={25} /></div><span className="micro-label">latest live evidence package</span><h2>{new URL(scanResult.target).host} surface review</h2><p>Authorized passive reconnaissance of <strong>{scanResult.target}</strong>, including {scanResult.summary.routes} mapped routes, {scanResult.summary.services} reachable web services, and response policy inspection.</p><div className="report-meta"><span><Clock3 size={14} /> {formatTime(scanResult.scannedAt)}</span><span><Shield size={14} /> {scanResult.methodology.mode}</span><span><FileBarChart size={14} /> {scanResult.summary.findings} findings</span></div><div className="report-actions"><button className="primary-cta" onClick={() => generateReport()}><Download size={16} /> Download JSON package</button><button className="text-button" onClick={() => setToast('The JSON package contains the observed routes, services, headers-derived findings, technologies, and methodology.') }><Info size={15} /> Package contents</button></div></div><div className="report-preview"><div className="preview-top"><span>A</span><span>LIVE / {scanResult.id.slice(0, 6).toUpperCase()}</span></div><div className="preview-rule" /><div className="preview-title">surface<br /><em>review</em></div><div className="preview-footer"><span>{new URL(scanResult.target).host}</span><strong>{scanResult.posture.score}<span>/100</span></strong></div></div></section> : <section className="report-hero panel empty-report"><div className="report-hero-copy"><div className="report-file-icon"><FileText size={25} /></div><span className="micro-label">no live package</span><h2>Run a scan before exporting.</h2><p>Reports are generated only from observed target data. No seeded or sample findings are included.</p></div></section>}
      <section className="report-history panel"><PanelHeader title="Report history" meta={`${scanHistory.length} packages`} icon={FileBarChart} /><div className="history-row header"><span>Package</span><span>Scope</span><span>Created</span><span>Status</span><span /></div>{scanHistory.length ? scanHistory.map((report) => <div className="history-row" key={report.id}><span className="report-name"><span className="mini-doc"><FileText size={14} /></span><strong>{new URL(report.target).host} surface review</strong></span><span>{report.findings} findings · {report.mode || 'passive'} · grade {report.posture?.grade || '—'}</span><span>{formatTime(report.scannedAt)}</span><span><span className="report-status">{report.state}</span></span><button className="icon-button subtle" onClick={() => generateReport(report.result)} aria-label={`Download report for ${report.target}`}><Download size={15} /></button></div>) : <div className="empty-state"><FileText size={20} /><strong>No report history</strong><span>Completed scans will appear here.</span></div>}</section>
    </>
  );
}

function ScanPanel({ target, setTarget, authorized, setAuthorized, scanMode, setScanMode, onStart, onClose }) {
  return <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && onClose()}><section className="scan-modal" role="dialog" aria-modal="true" aria-labelledby="scan-modal-title"><button className="modal-close" onClick={onClose} aria-label="Close scan panel"><X size={18} /></button><div className="modal-icon"><Radar size={20} /></div><span className="micro-label">new reconnaissance run</span><h2 id="scan-modal-title">Map a web surface.</h2><p>Use a domain you own or have explicit permission to assess. Argus never attempts authentication or exploit payloads.</p><label className="modal-field"><span>Target URL</span><div><Globe2 size={16} /><input autoFocus value={target} onChange={(event) => setTarget(event.target.value)} placeholder="https://your-domain.com" /></div></label><label className="modal-authorization"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} /><span className="custom-checkbox">{authorized && <Check size={13} />}</span><span>I have authorization to scan this target.</span></label><div className="modal-mode-picker"><span className="micro-label">validation mode</span><button className={scanMode === 'passive' ? 'selected' : ''} onClick={() => setScanMode('passive')}><Shield size={14} /><strong>Passive reconnaissance</strong><small>GET only, headers, crawl, and fixed web-port checks</small></button><button className={scanMode === 'active' ? 'selected active' : ''} onClick={() => setScanMode('active')}><Zap size={14} /><strong>Controlled active validation</strong><small>GET / HEAD / OPTIONS only, bounded to same-origin routes</small></button></div><div className={`modal-active-warning ${scanMode === 'active' ? 'visible' : ''}`}><AlertTriangle size={14} /><span>Active mode sends additional safe requests. Use only with written authorization. No auth, brute force, destructive methods, or exploit payloads.</span></div><div className="modal-scope"><span><LockKeyhole size={14} /> scope</span><span>Public web routes</span><span>Headers + cookies</span><span>{scanMode === 'active' ? 'Bounded active checks' : 'Passive components'}</span></div><button className="primary-cta modal-submit" disabled={!authorized || !target.trim()} onClick={onStart}><Play size={16} fill="currentColor" /> Start {scanMode === 'active' ? 'active validation' : 'safe scan'}</button></section></div>;
}

function FindingDrawer({ finding, ai, onClose }) {
  const triage = (ai?.triage || []).find((t) => t.id === finding.id);
  const review = (ai?.review || []).find((r) => r.id === finding.id);
  return <div className="drawer-backdrop" onMouseDown={(event) => event.target === event.currentTarget && onClose()}><aside className="finding-drawer" role="dialog" aria-modal="true"><div className="drawer-top"><span className={`severity-label ${finding.severity.toLowerCase()}`}><span className={`severity-pip ${finding.severity.toLowerCase()}`} />{finding.severity} severity</span><button className="icon-button" onClick={onClose} aria-label="Close finding"><X size={18} /></button></div><span className="micro-label">{finding.id} · {finding.category}</span><h2>{finding.title}</h2><p className="drawer-summary">{finding.summary}</p><div className="drawer-section"><span className="drawer-label"><Fingerprint size={14} /> evidence observed</span><code>{finding.evidence}</code></div><div className="drawer-section"><span className="drawer-label"><Code2 size={14} /> suggested validation track</span><div className="validation-card"><strong>{finding.technique}</strong><span>Confirm the condition in a controlled staging environment using the recorded evidence. Do not send exploit payloads to production.</span></div></div><div className="drawer-section"><span className="drawer-label"><Wrench size={14} /> recommended fix</span><p>{finding.fix}</p></div>{(triage || review) && <div className="drawer-section"><span className="drawer-label"><Sparkles size={14} /> AI guidance</span>{triage && <div className="validation-card"><strong>Priority: {triage.priority}</strong><span>{triage.why}</span></div>}{triage?.fix && <p>{triage.fix}</p>}{review?.likelyFalsePositive && <p className="fp-flag">Likely false positive: {review.note}</p>}</div>}<div className="drawer-footer"><span><Globe2 size={14} /> {finding.host}{finding.path}</span><button className="primary-cta" onClick={onClose}><Check size={15} /> Mark understood</button></div></aside></div>;
}

function AssistantView({ messages, input, setInput, busy, onAsk, scanResult }) {
  return (
    <>
      <PageTitle eyebrow="assistant / scan analyst" title="Ask about what was observed." description="The assistant answers from the live scan result only — it will not invent findings or speculate beyond the evidence. Set ARGUS_AI_API_KEY to enable it." />
      <section className="panel ai-panel chat-panel">
        <div className="panel-title-row"><span><BrainCircuit size={14} /> Scan assistant</span><span className="panel-meta">{scanResult ? new URL(scanResult.target).host : 'no scan loaded'}</span></div>
        <div className="chat-log">
          {messages.length === 0 && <div className="empty-state"><BrainCircuit size={20} /><strong>No questions yet</strong><span>Ask something like “what should I fix first?” or “why is this High?”</span></div>}
          {messages.map((m, i) => <div key={i} className={`chat-msg ${m.role} ${m.error ? 'error' : ''}`}><span className="chat-role">{m.role === 'user' ? 'you' : 'assistant'}</span><p>{m.text}</p></div>)}
        </div>
        <form className="chat-input" onSubmit={(e) => { e.preventDefault(); onAsk(input); }}>
          <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="Ask about the scan result…" disabled={busy} />
          <button type="submit" className="primary-cta" disabled={busy || !input.trim()}>{busy ? 'Thinking…' : 'Ask'}</button>
        </form>
      </section>
    </>
  );
}

function AssetsView({ scanHistory }) {
  const assets = scanHistory.map((entry) => {
    const r = entry.result || {};
    let host = entry.target;
    try { host = new URL(entry.target).host; } catch { /* keep raw */ }
    return {
      host,
      routes: (r.routes || []).length,
      services: (r.services || []).filter((s) => s.status === 'reachable').length,
      technologies: (r.technologies || []).map((t) => t.name),
      scannedAt: entry.scannedAt,
    };
  });
  return (
    <>
      <PageTitle eyebrow="assets / web inventory" title="What the scans have seen." description="Every asset observed across completed scans: hosts, mapped routes, reachable services, and the technologies detected on them." />
      <section className="panel assets-panel">
        <div className="panel-title-row"><span><Globe2 size={14} /> Observed assets</span><span className="panel-meta">{assets.length} {assets.length === 1 ? 'host' : 'hosts'}</span></div>
        {assets.length ? <div className="asset-table"><div className="asset-row asset-head"><span>Host</span><span>Routes</span><span>Services</span><span>Technologies</span><span>Scanned</span></div>{assets.map((a) => <div className="asset-row" key={a.host + a.scannedAt}><strong>{a.host}</strong><span>{a.routes}</span><span>{a.services}</span><span className="asset-tech">{a.technologies.join(', ') || '—'}</span><span>{formatTime(a.scannedAt)}</span></div>)}</div>
        : <div className="empty-state"><Globe2 size={20} /><strong>No assets yet</strong><span>Run a scan to populate the asset inventory.</span></div>}
      </section>
    </>
  );
}

function PolicyView() {
  const policies = [
    { name: 'Transport security', checks: 'HTTP-to-HTTPS redirect, TLS certificate expiry, and mixed-content references.' },
    { name: 'Security headers', checks: 'HSTS, Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, X-Content-Type-Options.' },
    { name: 'Session security', checks: 'Cookie Secure/HttpOnly/SameSite attributes and __Host-/__Secure- prefix rules.' },
    { name: 'Browser policy', checks: 'CSP inline/eval allowances, wildcard script sources, object-src and base-uri coverage.' },
    { name: 'Information exposure', checks: 'Server and runtime version banners, source-map references, robots.txt disclosures.' },
    { name: 'Request integrity', checks: 'Observable CSRF tokens on POST forms and password form actions over HTTP.' },
    { name: 'Cross-origin policy', checks: 'CORS origin reflection and Subresource Integrity on external scripts.' },
    { name: 'HTTP method policy', checks: 'TRACE advertisement and OPTIONS Allow headers.' },
  ];
  return (
    <>
      <PageTitle eyebrow="policy library / control reference" title="What Argus checks." description="The passive control families the scanner evaluates on every authorized target. Every finding maps back to one of these." />
      <section className="panel policy-panel">
        <div className="panel-title-row"><span><BookOpen size={14} /> Control families</span><span className="panel-meta">{policies.length} families</span></div>
        <div className="policy-list">{policies.map((p) => <div className="policy-row" key={p.name}><strong>{p.name}</strong><span>{p.checks}</span></div>)}</div>
      </section>
    </>
  );
}

function SettingsView() {
  const [config, setConfig] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    fetch('/api/config').then((r) => r.json()).then((d) => active && setConfig(d)).catch((e) => active && setError(e.message));
    return () => { active = false; };
  }, []);
  return (
    <>
      <PageTitle eyebrow="settings / runtime configuration" title="How this instance runs." description="A read-only view of the effective configuration. Change values in .env and restart the app to apply." />
      <section className="panel settings-panel">
        <div className="panel-title-row"><span><Settings2 size={14} /> Effective configuration</span><span className="panel-meta">{config?.isProduction ? 'production' : 'development'}</span></div>
        {error && <p className="ai-note">{error}</p>}
        {!config && !error && <p className="ai-note">Loading…</p>}
        {config && <div className="settings-grid">
          <div><span>Listen</span><strong>{config.host}:{config.port}</strong></div>
          <div><span>Target allowlist</span><strong>{config.allowedTargets.join(', ') || 'any public host'}</strong></div>
          <div><span>Private targets</span><strong>{config.allowPrivateTargets ? 'allowed (testing)' : 'blocked'}</strong></div>
          <div><span>AI assistant</span><strong>{config.ai.enabled ? `on · ${config.ai.model}` : 'off'}</strong></div>
          <div><span>Scan limit</span><strong>{config.limits.scanPer10Min} / 10 min</strong></div>
          <div><span>API limit</span><strong>{config.limits.apiPerMin} / min</strong></div>
          <div><span>Concurrent scans</span><strong>{config.limits.maxConcurrentScans}</strong></div>
          <div><span>Crawl budget</span><strong>{config.limits.maxCrawlRoutes} routes</strong></div>
          <div><span>Data directory</span><strong>{config.dataDir}</strong></div>
        </div>}
      </section>
    </>
  );
}

function PageTitle({ eyebrow, title, description, action }) {
  return <section className="page-heading inner-heading intro-reveal"><div><div className="eyebrow"><span className="eyebrow-line" /> {eyebrow}</div><h1>{title}</h1><p className="heading-copy">{description}</p></div><div className="page-title-action">{action}</div></section>;
}

function ScanProgress({ progress, stageIndex, large = false }) {
  return <div className={`scan-progress ${large ? 'large' : ''}`}><div className="progress-header"><span>{large ? 'mapping attack surface' : 'mapping surface'}</span><strong>{progress}%</strong></div><div className="progress-track"><i style={{ width: `${progress}%` }} /></div><div className="stage-list">{scanStages.map((stage, index) => { const Icon = stage.icon; return <div className={`${index < stageIndex ? 'done' : ''} ${index === stageIndex ? 'active' : ''}`} key={stage.label}><span className="stage-icon">{index < stageIndex ? <Check size={13} /> : <Icon size={14} />}</span><span>{stage.label}</span></div>; })}</div></div>;
}

function Metric({ label, value, detail, tone, icon: Icon }) { return <div className="metric"><div className={`metric-icon ${tone}`}><Icon size={16} /></div><div className="metric-content"><span>{label}</span><strong>{value}</strong><small className={tone === 'red' ? 'negative' : ''}>{detail}</small></div></div>; }
function PanelHeader({ title, meta, onClick, icon: Icon }) { return <div className="panel-header"><div className="panel-title"><span className="panel-title-icon"><Icon size={15} /></span><h3>{title}</h3></div>{onClick ? <button className="panel-link" onClick={onClick}>{meta} <ArrowUpRight size={13} /></button> : <span className="panel-meta">{meta}</span>}</div>; }
function RecentScan({ target, scannedAt, state, findings, posture }) { return <div className="recent-scan"><div className="recent-site-icon"><Globe2 size={15} /></div><div className="recent-scan-copy"><strong>{new URL(target).host}</strong><span>{formatTime(scannedAt)}</span></div><span className="recent-status"><span className="status-dot" />{state}</span><span className="recent-findings">{findings} finding{findings === 1 ? '' : 's'}</span><span className={`grade grade-${(posture?.grade || '—').toLowerCase()}`}>{posture?.grade || '—'}</span><ChevronRight size={15} className="recent-chevron" /></div>; }
function SeverityBadge({ severity }) { return <span className={`severity-badge ${severity.toLowerCase()}`}><span className="severity-pip" />{severity}</span>; }
function MoreDots() { return <span className="more-dots"><i /><i /><i /></span>; }
function stageIndexFor(stage = '') { return ['Target intake', 'Surface mapping', 'Policy checks', 'Report assembly', 'Complete'].findIndex((item) => item === stage) >= 0 ? ['Target intake', 'Surface mapping', 'Policy checks', 'Report assembly', 'Complete'].findIndex((item) => item === stage) : 0; }
function formatTime(value) { return value ? new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '—'; }
function formatDuration(value = 0) { return value < 1000 ? `${value}ms` : `${(value / 1000).toFixed(1)}s`; }
function formatCves(value) { if (!value) return ''; const list = Array.isArray(value) ? value : [value]; return list.length ? ` · ${list.join(', ')}` : ''; }
async function readApiJson(response) {
  const text = await response.text();
  if (!text.trim()) throw new Error(`Scanner API unavailable or returned an empty response (HTTP ${response.status}). Keep the scanner process running with npm run dev.`);
  try { return JSON.parse(text); } catch { throw new Error(`Scanner API returned invalid JSON (HTTP ${response.status}). Check the server terminal for errors.`); }
}

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="fatal-error">
        <div className="fatal-card">
          <strong>Argus hit an unexpected error.</strong>
          <p>{this.state.error.message}</p>
          <button className="primary-cta" onClick={() => window.location.reload()}>Reload the dashboard</button>
        </div>
      </div>
    );
  }
}

createRoot(document.getElementById('root')).render(<ErrorBoundary><App /></ErrorBoundary>);
