import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Cpu,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import BulkActionToolbar, {
  formatAnalystReviewLabel,
} from '../components/common/BulkActionToolbar';
import LogSetListTable from '../components/common/LogSetListTable';
import ThreatDetectionDetailsView from '../components/threats/ThreatDetectionDetailsView';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import { useAuth } from '../hooks/useAuth';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import { useLogSetOverview } from '../hooks/useLogSetOverview';
import {
  fetchThreatDetectionMlAnalysisApi,
  fetchThreatDetectionResultsApi,
  fetchThreatDetectionSummaryApi,
  runThreatDetectionApi,
} from '../services/api';

function formatEventTime(ts) {
  if (!ts) return '—';
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return String(ts);
  return dt.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function getSeverityBadgeClass(severity) {
  const s = String(severity || 'LOW').toUpperCase();
  if (s === 'CRITICAL') return 'is-critical';
  if (s === 'HIGH') return 'is-high';
  if (s === 'MEDIUM') return 'is-medium';
  return 'is-low';
}

function ThreatDetectionPage() {
  const { user } = useAuth();
  const { settings } = useSettings();
  const { activeLogSetId } = useLogSet();
  const [inspectedLogSet, setInspectedLogSet] = useState(null);
  const [activeTab, setActiveTab] = useState('results');
  const [selectedDetectionId, setSelectedDetectionId] = useState(null);
  const [selectedIds, setSelectedIds] = useState([]);

  const pageSize = Number(settings?.application?.table_page_size || 25);
  const logSetList = useLogSetOverview({ pageSize, activeLogSetId });
  const scopedLogSetId = inspectedLogSet?.id || activeLogSetId || null;

  const [summary, setSummary] = useState(null);
  const [results, setResults] = useState([]);
  const [totalResults, setTotalResults] = useState(0);
  const [mlAnalysis, setMlAnalysis] = useState(null);

  const [loadingSummary, setLoadingSummary] = useState(true);
  const [loadingResults, setLoadingResults] = useState(true);
  const [loadingMl, setLoadingMl] = useState(false);
  const [runningDetection, setRunningDetection] = useState(false);

  const [errorMessage, setErrorMessage] = useState('');
  const [runFeedback, setRunFeedback] = useState(null);

  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebouncedValue(searchQuery, 280);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [methodFilter, setMethodFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('time');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);

  const loadSummary = useCallback(async () => {
    setLoadingSummary(true);
    try {
      const data = await fetchThreatDetectionSummaryApi(scopedLogSetId);
      setSummary(data);
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load threat detection summary.'
      );
    } finally {
      setLoadingSummary(false);
    }
  }, [scopedLogSetId]);

  const loadResults = useCallback(async (signal) => {
    if (!inspectedLogSet?.id) {
      setLoadingResults(false);
      return;
    }
    setLoadingResults(true);
    setErrorMessage('');
    try {
      const data = await fetchThreatDetectionResultsApi(
        {
          search: debouncedSearch,
          status: statusFilter,
          severity: severityFilter,
          method: methodFilter,
          sort_by: sortBy,
          sort_dir: sortDir,
          limit: pageSize,
          offset: page * pageSize,
          log_set_id: inspectedLogSet.id,
        },
        { signal }
      );
      setResults(data.results || []);
      setTotalResults(Number(data.total || 0));
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load detection results.'
      );
    } finally {
      setLoadingResults(false);
    }
  }, [debouncedSearch, statusFilter, severityFilter, methodFilter, sortBy, sortDir, page, pageSize, inspectedLogSet?.id]);

  const loadMlAnalysis = useCallback(async () => {
    setLoadingMl(true);
    try {
      const data = await fetchThreatDetectionMlAnalysisApi(scopedLogSetId);
      setMlAnalysis(data);
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load ML analysis details.'
      );
    } finally {
      setLoadingMl(false);
    }
  }, [scopedLogSetId]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  useEffect(() => {
    const controller = new AbortController();
    loadResults(controller.signal);
    return () => controller.abort();
  }, [loadResults]);

  useEffect(() => {
    if (activeTab === 'ml') {
      loadMlAnalysis();
    }
  }, [activeTab, loadMlAnalysis]);

  const handleRunDetection = async () => {
    if (runningDetection) return;
    setRunningDetection(true);
    setErrorMessage('');
    setRunFeedback(null);
    try {
      const res = await runThreatDetectionApi();
      setRunFeedback(res);
      await Promise.all([
        loadSummary(),
        loadResults(),
        activeTab === 'ml' ? loadMlAnalysis() : Promise.resolve(),
      ]);
    } catch (err) {
      setRunFeedback({
        status: 'FAILED',
        message:
          err?.response?.data?.detail ||
          err?.message ||
          'Detection run failed.',
      });
    } finally {
      setRunningDetection(false);
    }
  };

  if (selectedDetectionId) {
    return (
      <ThreatDetectionDetailsView
        detectionId={selectedDetectionId}
        onBack={() => setSelectedDetectionId(null)}
      />
    );
  }

  const totalPages = Math.max(1, Math.ceil(totalResults / pageSize));

  return (
    <div className="cbl-threat-detection-page">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Threat Detection</h1>
          <p className="cbl-dash-welcome-sub">
            Identify and analyze suspicious activities using ML and security rules.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary d-inline-flex align-items-center gap-2 rounded-3 cbl-log-upload-btn"
          onClick={handleRunDetection}
          disabled={runningDetection}
        >
          <Play size={15} />
          <span>{runningDetection ? 'Processing...' : 'Run Detection'}</span>
        </button>
      </div>

      {runFeedback ? (
        <div
          className={`alert ${
            runFeedback.status === 'FAILED'
              ? 'alert-danger'
              : runFeedback.status === 'NO_PROCESSED_LOGS'
                ? 'alert-warning'
                : 'alert-success'
          } d-flex flex-wrap align-items-center justify-content-between gap-2 rounded-4 mb-4 small`}
          role="status"
        >
          <div className="d-flex align-items-center gap-2">
            {runFeedback.status === 'FAILED' ||
            runFeedback.status === 'NO_PROCESSED_LOGS' ? (
              <AlertCircle size={16} />
            ) : (
              <CheckCircle2 size={16} />
            )}
            <span>{runFeedback.message}</span>
          </div>

          {runFeedback.status === 'NO_PROCESSED_LOGS' ? (
            <Link to="/log-analysis" className="btn btn-sm btn-warning fw-semibold">
              Go to Log Analysis
            </Link>
          ) : null}
        </div>
      ) : null}

      {errorMessage ? (
        <div
          className="alert alert-danger d-flex align-items-center justify-content-between gap-2 rounded-4 mb-4 small"
          role="alert"
        >
          <div className="d-flex align-items-center gap-2">
            <AlertCircle size={16} />
            <span>{errorMessage}</span>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-outline-danger"
            onClick={() => {
              loadSummary();
              loadResults();
            }}
          >
            Retry
          </button>
        </div>
      ) : null}

      <div className="row g-3 mb-4">
        <div className="col-12 col-md-4">
          <div className="cbl-dash-card cbl-dash-metric-card h-100">
            <div className="d-flex align-items-center gap-2">
              <span className="cbl-dash-metric-icon is-purple">
                <Cpu size={18} />
              </span>
              <span className="cbl-dash-metric-label">Total Events</span>
            </div>
            {loadingSummary ? (
              <div className="cbl-dash-skeleton mt-3" />
            ) : (
              <div className="cbl-dash-metric-value">
                {Number(summary?.total_events || 0).toLocaleString()}
              </div>
            )}
          </div>
        </div>

        <div className="col-12 col-md-4">
          <div className="cbl-dash-card cbl-dash-metric-card h-100">
            <div className="d-flex align-items-center gap-2">
              <span className="cbl-dash-metric-icon is-rose">
                <ShieldAlert size={18} />
              </span>
              <span className="cbl-dash-metric-label">Suspicious</span>
            </div>
            {loadingSummary ? (
              <div className="cbl-dash-skeleton mt-3" />
            ) : (
              <div className="cbl-dash-metric-value">
                {Number(summary?.suspicious_count || 0).toLocaleString()}
              </div>
            )}
          </div>
        </div>

        <div className="col-12 col-md-4">
          <div className="cbl-dash-card cbl-dash-metric-card h-100">
            <div className="d-flex align-items-center gap-2">
              <span className="cbl-dash-metric-icon is-emerald">
                <ShieldCheck size={18} />
              </span>
              <span className="cbl-dash-metric-label">Normal</span>
            </div>
            {loadingSummary ? (
              <div className="cbl-dash-skeleton mt-3" />
            ) : (
              <div className="cbl-dash-metric-value">
                {Number(summary?.normal_count || 0).toLocaleString()}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="cbl-td-tabs mb-3" role="tablist" aria-label="Detection views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'results'}
          className={`cbl-td-tab-btn${activeTab === 'results' ? ' is-active' : ''}`}
          onClick={() => setActiveTab('results')}
        >
          Detection Results
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'ml'}
          className={`cbl-td-tab-btn${activeTab === 'ml' ? ' is-active' : ''}`}
          onClick={() => setActiveTab('ml')}
        >
          ML Analysis
        </button>
      </div>

      {activeTab === 'results' ? (
        !inspectedLogSet ? (
          <LogSetListTable
            title="Threat Detection Log Sets"
            columns={[
              { key: 'name', label: 'Log Set Name', className: 'fw-semibold' },
              {
                key: 'total_records',
                label: 'Total Records',
                render: (r) => Number(r.threat_detection?.total_records ?? r.total_records ?? 0).toLocaleString(),
              },
              {
                key: 'threat_count',
                label: 'Threat Count',
                render: (r) => (
                  <span className="fw-semibold text-danger">
                    {Number(r.threat_detection?.threat_count || 0).toLocaleString()}
                  </span>
                ),
              },
              { key: 'critical', label: 'Critical', render: (r) => Number(r.threat_detection?.critical || 0).toLocaleString() },
              { key: 'high', label: 'High', render: (r) => Number(r.threat_detection?.high || 0).toLocaleString() },
              { key: 'medium', label: 'Medium', render: (r) => Number(r.threat_detection?.medium || 0).toLocaleString() },
              { key: 'low', label: 'Low', render: (r) => Number(r.threat_detection?.low || 0).toLocaleString() },
              {
                key: 'status',
                label: 'Status',
                render: (r) => {
                  const st = r.threat_detection?.status || 'Clean';
                  return (
                    <span
                      className={`cbl-log-status-pill ${
                        st === 'Threats Detected' ? 'is-failed' : 'is-completed'
                      }`}
                    >
                      {st}
                    </span>
                  );
                },
              },
            ]}
            rows={logSetList.rows}
            total={logSetList.total}
            loading={logSetList.loading}
            error={logSetList.error}
            search={logSetList.search}
            onSearchChange={logSetList.setSearch}
            statusFilter={logSetList.statusFilter}
            statusOptions={[
              { value: 'ALL', label: 'All Statuses' },
              { value: 'THREATS DETECTED', label: 'Threats Detected' },
              { value: 'CLEAN', label: 'Clean' },
            ]}
            onStatusChange={logSetList.setStatusFilter}
            sortOrder={logSetList.sortOrder}
            onSortChange={logSetList.setSortOrder}
            onRefresh={logSetList.refresh}
            page={logSetList.page}
            pageSize={pageSize}
            onPageChange={logSetList.setPage}
            onViewDetails={(row) => {
              setInspectedLogSet(row);
              setSelectedIds([]);
              setPage(0);
            }}
            emptyTitle="No Log Sets found for Threat Detection."
            emptySubtitle="Upload security logs in Log Analysis to create a Log Set."
          />
        ) : (
        <div className="cbl-dash-card">
          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3 pb-2 border-bottom">
            <div className="d-flex align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                onClick={() => {
                  setInspectedLogSet(null);
                  setSelectedIds([]);
                  setPage(0);
                }}
              >
                <ArrowLeft size={14} />
                <span>Back to Log Sets</span>
              </button>
              <span className="fw-bold">{inspectedLogSet.name}</span>
              <span className="badge bg-light text-secondary border">
                {totalResults} event(s)
              </span>
            </div>
          </div>
          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
            <div className="cbl-log-filter-search" style={{ minWidth: '220px' }}>
              <Search size={14} className="cbl-log-filter-icon" />
              <input
                type="search"
                className="form-control form-control-sm ps-4"
                placeholder="Search IP or activity..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(0);
                }}
                aria-label="Search detection results by IP or activity"
              />
            </div>

            <div className="d-flex flex-wrap align-items-center gap-2">
              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setPage(0);
                }}
                aria-label="Filter by detection status"
              >
                <option value="ALL">All Statuses</option>
                <option value="SUSPICIOUS">Suspicious</option>
                <option value="NORMAL">Normal</option>
              </select>

              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value);
                  setPage(0);
                }}
                aria-label="Filter by severity"
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>

              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={methodFilter}
                onChange={(e) => {
                  setMethodFilter(e.target.value);
                  setPage(0);
                }}
                aria-label="Filter by detection method"
              >
                <option value="ALL">All Methods</option>
                <option value="ML_RULES">ML + Rules</option>
                <option value="ML_ONLY">ML Only</option>
              </select>

              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={`${sortBy}:${sortDir}`}
                onChange={(e) => {
                  const [sb, sd] = e.target.value.split(':');
                  setSortBy(sb);
                  setSortDir(sd);
                  setPage(0);
                }}
                aria-label="Sort detection results"
              >
                <option value="time:desc">Newest First</option>
                <option value="time:asc">Oldest First</option>
                <option value="score:desc">Highest Score</option>
                <option value="score:asc">Lowest Score</option>
              </select>

              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                onClick={() => {
                  loadSummary();
                  loadResults();
                }}
                disabled={loadingResults}
              >
                <RefreshCw size={14} />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          {loadingResults ? (
            <div className="cbl-dash-skeleton" style={{ height: '210px' }} />
          ) : results.length === 0 ? (
            <div className="text-center py-4 text-secondary">
              <p className="fw-medium mb-1">No threat detection results found.</p>
              {!summary?.has_processed_logs ? (
                <p className="small mb-2">
                  No processed logs available yet. Upload and process a log file first.
                </p>
              ) : (
                <p className="small mb-2">
                  Click <strong>Run Detection</strong> above to analyze eligible processed logs.
                </p>
              )}
              {!summary?.has_processed_logs ? (
                <Link to="/log-analysis" className="btn btn-sm btn-outline-primary rounded-3">
                  Go to Log Analysis
                </Link>
              ) : null}
            </div>
          ) : (
            <>
              <BulkActionToolbar
                selectedIds={selectedIds}
                idField="alert_ids"
                totalMatching={totalResults}
                allPageSelected={
                  results.length > 0 &&
                  results.every((item) => selectedIds.includes(item.id))
                }
                onSelectAllMatching={async () => {
                  try {
                    const allRes = await fetchThreatDetectionResultsApi({
                      search: searchQuery,
                      status: statusFilter,
                      severity: severityFilter,
                      method: methodFilter,
                      sort_by: sortBy,
                      sort_dir: sortDir,
                      limit: 1000,
                      offset: 0,
                    });
                    setSelectedIds((allRes.results || []).map((r) => r.id).filter(Boolean));
                  } catch {
                    // Keep current selection if fetch fails
                  }
                }}
                onClearSelection={() => setSelectedIds([])}
                onCompleted={async () => {
                  setSelectedIds([]);
                  await Promise.all([loadSummary(), loadResults()]);
                }}
                currentUserId={user?.id || ''}
              />

              <div className="table-responsive">
                <table className="cbl-dash-table">
                  <thead>
                    <tr>
                      <th style={{ width: '36px' }}>
                        <input
                          type="checkbox"
                          className="form-check-input"
                          aria-label="Select all detections on page"
                          checked={
                            results.length > 0 &&
                            results.every((item) => selectedIds.includes(item.id))
                          }
                          onChange={(e) => {
                            const pageIds = results.map((r) => r.id).filter(Boolean);
                            if (e.target.checked) {
                              setSelectedIds((prev) =>
                                Array.from(new Set([...prev, ...pageIds]))
                              );
                            } else {
                              setSelectedIds((prev) =>
                                prev.filter((id) => !pageIds.includes(id))
                              );
                            }
                          }}
                        />
                      </th>
                      <th>Time</th>
                      <th>Source IP</th>
                      <th>Dest IP</th>
                      <th>Activity</th>
                      <th>Method</th>
                      <th>Score</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Review</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((item) => {
                      const rowId = item.id || item.detection_id;
                      const isChecked = selectedIds.includes(item.id);
                      return (
                        <tr
                          key={rowId}
                          style={{ cursor: 'pointer' }}
                          onClick={() => setSelectedDetectionId(rowId)}
                        >
                          <td onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              className="form-check-input"
                              aria-label={`Select detection ${item.detection_id || rowId}`}
                              checked={isChecked}
                              onChange={(e) => {
                                if (!item.id) return;
                                if (e.target.checked) {
                                  setSelectedIds((prev) =>
                                    prev.includes(item.id) ? prev : [...prev, item.id]
                                  );
                                } else {
                                  setSelectedIds((prev) =>
                                    prev.filter((id) => id !== item.id)
                                  );
                                }
                              }}
                            />
                          </td>
                          <td className="text-nowrap">{formatEventTime(item.timestamp)}</td>
                          <td className="text-nowrap fw-medium">{item.source_ip || '—'}</td>
                          <td className="text-nowrap">{item.destination_ip || '—'}</td>
                          <td>{item.activity}</td>
                          <td className="small text-secondary">{item.detection_method}</td>
                          <td className="fw-semibold">{item.confidence_pct}%</td>
                          <td>
                            <span
                              className={`cbl-dash-severity-pill ${getSeverityBadgeClass(
                                item.severity
                              )}`}
                            >
                              {item.severity}
                            </span>
                          </td>
                          <td>
                            <span
                              className={`cbl-td-status-pill ${
                                item.status_label === 'Suspicious'
                                  ? 'is-suspicious'
                                  : 'is-normal'
                              }`}
                            >
                              {item.status_label}
                            </span>
                          </td>
                          <td className="small text-nowrap text-secondary">
                            {formatAnalystReviewLabel(item.analyst_status)}
                          </td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-sm btn-link p-0 text-decoration-none fw-semibold"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedDetectionId(rowId);
                              }}
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="d-flex align-items-center justify-content-between mt-3 pt-2 border-top">
                <span className="small text-secondary">
                  Showing {results.length} of {totalResults} event(s)
                </span>
                <div className="d-flex align-items-center gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={page === 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                  >
                    Previous
                  </button>
                  <span className="small fw-semibold">
                    Page {page + 1} of {totalPages}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={page + 1 >= totalPages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
        )
      ) : (
        <div className="row g-3">
          <div className="col-12 col-lg-6">
            <div className="cbl-dash-card h-100">
              <h2 className="cbl-dash-card-title mb-3">
                Model &amp; Evaluation Information
              </h2>
              {loadingMl || !mlAnalysis ? (
                <div className="cbl-dash-skeleton" style={{ height: '210px' }} />
              ) : (
                <div className="small d-flex flex-column gap-2">
                  <div>
                    <span className="text-secondary fw-semibold">Primary Model: </span>
                    <span className="fw-bold">
                      {mlAnalysis?.model_info?.model_name || 'Authentication Suspicion Model'}{' '}
                      {mlAnalysis?.model_info?.model_version
                        ? `(v${mlAnalysis.model_info.model_version})`
                        : ''}
                    </span>
                  </div>
                  <div>
                    <span className="text-secondary fw-semibold">Algorithm: </span>
                    <span>{mlAnalysis?.model_info?.algorithm || '—'}</span>
                  </div>
                  <div>
                    <span className="text-secondary fw-semibold">Companion Models: </span>
                    <span>
                      {Array.isArray(mlAnalysis?.model_info?.companion_models)
                        ? mlAnalysis.model_info.companion_models.join(', ')
                        : '—'}
                    </span>
                  </div>
                  <div>
                    <span className="text-secondary fw-semibold">Score Semantics: </span>
                    <span>
                      {mlAnalysis?.model_info?.score_meaning ||
                        'ML suspicion scores are prioritization indicators for analyst review, not definitive proof of an attack.'}
                    </span>
                  </div>

                  <hr className="my-2" />

                  <div className="row g-2">
                    <div className="col-6">
                      <div className="text-secondary fw-semibold">
                        Validation Detection Rate (Top 5%)
                      </div>
                      <div className="fw-bold">
                        {mlAnalysis?.evaluation_metrics?.val_recall_5pct ?? 'Not available'}
                      </div>
                    </div>
                    <div className="col-6">
                      <div className="text-secondary fw-semibold">
                        Test Detection Rate (Top 5%)
                      </div>
                      <div className="fw-bold">
                        {mlAnalysis?.evaluation_metrics?.test_recall_5pct ?? 'Not available'}
                      </div>
                    </div>
                    <div className="col-6">
                      <div className="text-secondary fw-semibold">
                        Retrieval Precision (PR-AUC)
                      </div>
                      <div className="fw-bold">
                        {mlAnalysis?.evaluation_metrics?.test_pu_ap_retrieval ?? 'Not available'}
                      </div>
                    </div>
                    <div className="col-6">
                      <div className="text-secondary fw-semibold">
                        Accuracy / Precision / F1
                      </div>
                      <div className="fw-bold text-secondary">
                        {mlAnalysis?.evaluation_metrics?.accuracy || 'Not available'}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="col-12 col-lg-6">
            <div className="cbl-dash-card h-100">
              <h2 className="cbl-dash-card-title mb-3">
                Detection Score Distribution
              </h2>
              {loadingMl || !mlAnalysis ? (
                <div className="cbl-dash-skeleton" style={{ height: '210px' }} />
              ) : (
                <div style={{ width: '100%', height: 220 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={mlAnalysis.score_distribution}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" vertical={false} />
                      <XAxis dataKey="range" tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                      <Tooltip />
                      <Bar dataKey="count" fill="#623BFF" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {mlAnalysis?.feature_importance?.length > 0 ? (
            <div className="col-12">
              <div className="cbl-dash-card">
                <h2 className="cbl-dash-card-title mb-3">
                  Model Feature Importance (PU-Bagging Random Forest)
                </h2>
                <div style={{ width: '100%', height: 240 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={mlAnalysis.feature_importance}
                      layout="vertical"
                      margin={{ left: 40, right: 20 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" horizontal={false} />
                      <XAxis type="number" tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                      <YAxis
                        type="category"
                        dataKey="feature"
                        width={170}
                        tick={{ fontSize: 11, fill: '#11152E' }}
                      />
                      <Tooltip />
                      <Bar dataKey="importance" fill="#405CFF" radius={[0, 6, 6, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

export default ThreatDetectionPage;
