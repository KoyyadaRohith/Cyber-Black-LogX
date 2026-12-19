import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Flame,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import IncidentDetailsView from '../components/incidents/IncidentDetailsView';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import { useAuth } from '../hooks/useAuth';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import {
  createIncidentApi,
  fetchIncidentsApi,
  fetchIncidentsDistributionApi,
  fetchIncidentsSummaryApi,
  fetchThreatDetectionResultsApi,
} from '../services/api';

const SEVERITY_COLORS = {
  CRITICAL: '#BE123C',
  HIGH: '#EF4444',
  MEDIUM: '#F59E0B',
  LOW: '#3B82F6',
};

function formatDateTime(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso);
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getSeverityBadgeClass(severity) {
  const s = String(severity || 'MEDIUM').toUpperCase();
  if (s === 'CRITICAL') return 'is-critical';
  if (s === 'HIGH') return 'is-high';
  if (s === 'MEDIUM') return 'is-medium';
  return 'is-low';
}

function getStatusBadgeClass(status) {
  const s = String(status || 'OPEN').toUpperCase();
  if (s === 'CLOSED') return 'is-uploaded';
  if (s === 'RESOLVED') return 'is-completed';
  if (s === 'INVESTIGATING' || s === 'CONTAINED') return 'is-processing';
  return 'is-failed';
}

function IncidentManagementPage() {
  const { user } = useAuth();
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);

  const [summary, setSummary] = useState(null);
  const [distribution, setDistribution] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [totalIncidents, setTotalIncidents] = useState(0);
  const [lastUpdated, setLastUpdated] = useState('');

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingList, setLoadingList] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  const { settings } = useSettings();
  const { activeLogSetId } = useLogSet();
  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebouncedValue(searchQuery, 280);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('created_at');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);

  // Create Incident modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [eligibleAlerts, setEligibleAlerts] = useState([]);
  const [loadingAlerts, setLoadingAlerts] = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState('');
  const [incTitle, setIncTitle] = useState('');
  const [incDescription, setIncDescription] = useState('');
  const [incSeverity, setIncSeverity] = useState('HIGH');
  const [incCategory, setIncCategory] = useState('Authentication');
  const [incNotes, setIncNotes] = useState('');
  const [assignToMe, setAssignToMe] = useState(true);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState('');

  const pageSize = Number(settings?.application?.table_page_size || 25);

  const loadOverview = useCallback(async () => {
    setLoadingOverview(true);
    try {
      const [sumData, distData] = await Promise.all([
        fetchIncidentsSummaryApi(activeLogSetId || null),
        fetchIncidentsDistributionApi(activeLogSetId || null),
      ]);
      setSummary(sumData);
      setDistribution(distData?.distribution || []);
      setLastUpdated(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      );
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load incident summary.'
      );
    } finally {
      setLoadingOverview(false);
    }
  }, [activeLogSetId]);

  const loadIncidents = useCallback(async (signal) => {
    setLoadingList(true);
    setErrorMessage('');
    try {
      const data = await fetchIncidentsApi(
        {
          search: debouncedSearch,
          severity: severityFilter,
          status: statusFilter,
          sort_by: sortBy,
          sort_dir: sortDir,
          limit: pageSize,
          offset: page * pageSize,
          ...(activeLogSetId ? { log_set_id: activeLogSetId } : {}),
        },
        { signal }
      );
      setIncidents(data.incidents || []);
      setTotalIncidents(Number(data.total || 0));
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load incidents.'
      );
    } finally {
      setLoadingList(false);
    }
  }, [debouncedSearch, severityFilter, statusFilter, sortBy, sortDir, page, pageSize, activeLogSetId]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    const controller = new AbortController();
    loadIncidents(controller.signal);
    return () => controller.abort();
  }, [loadIncidents]);

  const openCreateModal = async () => {
    setCreateOpen(true);
    setCreateError('');
    setLoadingAlerts(true);
    try {
      const res = await fetchThreatDetectionResultsApi({
        limit: 50,
        sort_by: 'score',
        sort_dir: 'desc',
        ...(activeLogSetId ? { log_set_id: activeLogSetId } : {}),
      });
      const items = res.results || [];
      setEligibleAlerts(items);
      if (items.length > 0) {
        const first = items[0];
        setSelectedAlertId(first.id);
        setIncTitle(first.activity || 'Security Incident Investigation');
        setIncSeverity(first.severity || 'HIGH');
        setIncCategory(first.activity || 'Authentication');
        setIncDescription(
          `Investigating ${first.activity || 'alert'} from ${first.source_ip || 'unknown source'}.`
        );
      } else {
        setSelectedAlertId('');
      }
    } catch (err) {
      setCreateError(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load detected alerts for incident creation.'
      );
    } finally {
      setLoadingAlerts(false);
    }
  };

  const handleAlertSelection = (alertId) => {
    setSelectedAlertId(alertId);
    const found = eligibleAlerts.find((a) => a.id === alertId);
    if (found) {
      setIncTitle(found.activity || 'Security Incident Investigation');
      setIncSeverity(found.severity || 'HIGH');
      setIncCategory(found.activity || 'Authentication');
      setIncDescription(
        `Investigating ${found.activity || 'alert'} from ${found.source_ip || 'unknown source'}.`
      );
    }
  };

  const handleCreateSubmit = async (e) => {
    e.preventDefault();
    if (creating) return;
    if (!selectedAlertId) {
      setCreateError('Please select a source alert.');
      return;
    }
    if (!incTitle.trim()) {
      setCreateError('Incident title is required.');
      return;
    }

    setCreating(true);
    setCreateError('');
    try {
      await createIncidentApi({
        source_alert_id: selectedAlertId,
        incident_title: incTitle.trim(),
        description: incDescription.trim(),
        severity: incSeverity,
        category: incCategory.trim() || 'Security Alert',
        assigned_to: assignToMe && user?.id ? user.id : null,
        investigation_notes: incNotes.trim(),
      });
      setCreateOpen(false);
      setIncNotes('');
      await Promise.all([loadOverview(), loadIncidents()]);
    } catch (err) {
      setCreateError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to create incident.'
      );
    } finally {
      setCreating(false);
    }
  };

  if (selectedIncidentId) {
    return (
      <IncidentDetailsView
        incidentId={selectedIncidentId}
        onBack={() => {
          setSelectedIncidentId(null);
          loadOverview();
          loadIncidents();
        }}
      />
    );
  }

  const totalPages = Math.max(1, Math.ceil(totalIncidents / pageSize));

  const summaryCards = [
    {
      label: 'Total Incidents',
      value: Number(summary?.total_incidents || 0).toLocaleString(),
      sub: 'Recorded SOC investigations',
      icon: AlertTriangle,
      tone: 'is-purple',
    },
    {
      label: 'Open Incidents',
      value: Number(summary?.open_incidents || 0).toLocaleString(),
      sub: `${Number(summary?.in_progress_incidents || 0)} currently in progress`,
      icon: AlertCircle,
      tone: 'is-amber',
    },
    {
      label: 'Critical / High Incidents',
      value: Number(summary?.critical_high_incidents || 0).toLocaleString(),
      sub: 'Priority response queue',
      icon: Flame,
      tone: 'is-rose',
    },
    {
      label: 'Resolved Incidents',
      value: Number(summary?.resolved_incidents || 0).toLocaleString(),
      sub: 'Resolved or closed',
      icon: ShieldCheck,
      tone: 'is-emerald',
    },
  ];

  return (
    <div className="cbl-incident-management-page">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Incident Management</h1>
          <p className="cbl-dash-welcome-sub">
            Manage, investigate, and track security incidents identified through threat detection and risk assessment.
          </p>
          {lastUpdated ? (
            <div className="small text-secondary mt-1">
              Last updated at {lastUpdated}
            </div>
          ) : null}
        </div>

        <div className="d-flex align-items-center gap-2">
          <button
            type="button"
            className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1 rounded-3"
            onClick={() => {
              loadOverview();
              loadIncidents();
            }}
            disabled={loadingOverview || loadingList}
          >
            <RefreshCw size={14} />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            className="btn btn-sm btn-primary d-inline-flex align-items-center gap-2 rounded-3 cbl-log-upload-btn"
            onClick={openCreateModal}
          >
            <Plus size={15} />
            <span>Create Incident</span>
          </button>
        </div>
      </div>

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
              loadOverview();
              loadIncidents();
            }}
          >
            Retry
          </button>
        </div>
      ) : null}

      <div className="row g-3 mb-4">
        {summaryCards.map((card) => {
          const IconComponent = card.icon;
          return (
            <div key={card.label} className="col-12 col-sm-6 col-xl-3">
              <div className="cbl-dash-card cbl-dash-metric-card h-100">
                <div className="d-flex align-items-center gap-2">
                  <span className={`cbl-dash-metric-icon ${card.tone}`}>
                    <IconComponent size={18} />
                  </span>
                  <span className="cbl-dash-metric-label">{card.label}</span>
                </div>
                {loadingOverview ? (
                  <div className="cbl-dash-skeleton mt-3 mb-2" />
                ) : (
                  <div className="cbl-dash-metric-value">{card.value}</div>
                )}
                <div className="cbl-dash-metric-sub">{card.sub}</div>
              </div>
            </div>
          );
        })}
      </div>

      <div className="cbl-dash-card mb-4">
        <h2 className="cbl-dash-card-title mb-3">Incident Severity Overview</h2>
        {loadingOverview ? (
          <div className="cbl-dash-skeleton" style={{ height: '180px' }} />
        ) : (
          <div style={{ width: '100%', height: 190 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" vertical={false} />
                <XAxis dataKey="severity" tick={{ fontSize: 12, fill: '#11152E' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                <Tooltip />
                <Bar dataKey="count" radius={[8, 8, 0, 0]} maxBarSize={56}>
                  {distribution.map((entry) => (
                    <Cell
                      key={entry.key}
                      fill={SEVERITY_COLORS[entry.key] || '#623BFF'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      <div className="cbl-dash-card">
        <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
          <h2 className="cbl-dash-card-title">Incidents</h2>

          <div className="d-flex flex-wrap align-items-center gap-2">
            <div className="cbl-log-filter-search" style={{ minWidth: '210px' }}>
              <Search size={14} className="cbl-log-filter-icon" />
              <input
                type="search"
                className="form-control form-control-sm ps-4"
                placeholder="Search ID, title, IP..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(0);
                }}
                aria-label="Search incidents"
              />
            </div>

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
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(0);
              }}
              aria-label="Filter by status"
            >
              <option value="ALL">All Statuses</option>
              <option value="OPEN">Open</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="RESOLVED">Resolved</option>
              <option value="CLOSED">Closed</option>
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
              aria-label="Sort incidents"
            >
              <option value="created_at:desc">Newest First</option>
              <option value="created_at:asc">Oldest First</option>
              <option value="severity:desc">Highest Severity</option>
              <option value="severity:asc">Lowest Severity</option>
            </select>
          </div>
        </div>

        {loadingList ? (
          <div className="cbl-dash-skeleton" style={{ height: '200px' }} />
        ) : incidents.length === 0 ? (
          <div className="text-center py-4 text-secondary">
            <p className="fw-medium mb-1">No security incidents found.</p>
            <p className="small mb-0">
              Click <strong>Create Incident</strong> above to open an investigation from a detected alert.
            </p>
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="cbl-dash-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Incident Title</th>
                    <th>Related Event</th>
                    <th>Severity</th>
                    <th>Category</th>
                    <th>Assigned</th>
                    <th>Updated</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((item) => (
                    <tr
                      key={item.id}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelectedIncidentId(item.id)}
                    >
                      <td className="small text-secondary text-nowrap">
                        {item.incident_code}
                      </td>
                      <td className="fw-semibold">{item.incident_title}</td>
                      <td className="small">
                        {item.related_event}
                        {item.source_ip ? ` (${item.source_ip})` : ''}
                      </td>
                      <td>
                        <span
                          className={`cbl-dash-severity-pill ${getSeverityBadgeClass(
                            item.severity
                          )}`}
                        >
                          {item.severity_label}
                        </span>
                      </td>
                      <td className="small text-secondary">{item.category}</td>
                      <td className="small">{item.assigned_analyst}</td>
                      <td className="text-nowrap small">
                        {formatDateTime(item.updated_at)}
                      </td>
                      <td>
                        <span
                          className={`cbl-log-status-pill ${getStatusBadgeClass(
                            item.status
                          )}`}
                        >
                          {item.status_label}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-link p-0 text-decoration-none fw-semibold"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedIncidentId(item.id);
                          }}
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="d-flex align-items-center justify-content-between mt-3 pt-2 border-top">
              <span className="small text-secondary">
                Showing {incidents.length} of {totalIncidents} incident(s)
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

      {createOpen ? (
        <div
          className="position-fixed top-0 start-0 w-100 h-100 d-flex align-items-center justify-content-center p-3"
          style={{ background: 'rgba(17, 21, 46, 0.5)', zIndex: 2000 }}
          role="dialog"
          aria-modal="true"
          onClick={() => !creating && setCreateOpen(false)}
        >
          <div
            className="cbl-dash-card w-100"
            style={{ maxWidth: '540px', background: '#ffffff' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="d-flex justify-content-between align-items-center mb-3">
              <h2 className="cbl-dash-card-title fs-5">Create Security Incident</h2>
              <button
                type="button"
                className="btn btn-sm btn-light border"
                onClick={() => setCreateOpen(false)}
                disabled={creating}
                aria-label="Close modal"
              >
                <X size={16} />
              </button>
            </div>

            {createError ? (
              <div className="alert alert-danger py-2 small mb-3">{createError}</div>
            ) : null}

            {loadingAlerts ? (
              <div className="cbl-dash-skeleton" style={{ height: '140px' }} />
            ) : eligibleAlerts.length === 0 ? (
              <div className="text-secondary small py-2">
                No detected alerts available yet. Upload logs and run Threat Detection before creating an incident.
              </div>
            ) : (
              <form onSubmit={handleCreateSubmit}>
                <div className="mb-3">
                  <label className="form-label small fw-semibold">Source Alert</label>
                  <select
                    className="form-select form-select-sm"
                    value={selectedAlertId}
                    onChange={(e) => handleAlertSelection(e.target.value)}
                    required
                  >
                    {eligibleAlerts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.detection_id} — {a.activity} ({a.severity})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="mb-3">
                  <label className="form-label small fw-semibold">Incident Title</label>
                  <input
                    type="text"
                    className="form-control form-control-sm"
                    value={incTitle}
                    onChange={(e) => setIncTitle(e.target.value)}
                    required
                  />
                </div>

                <div className="row g-2 mb-3">
                  <div className="col-6">
                    <label className="form-label small fw-semibold">Severity</label>
                    <select
                      className="form-select form-select-sm"
                      value={incSeverity}
                      onChange={(e) => setIncSeverity(e.target.value)}
                    >
                      <option value="CRITICAL">Critical</option>
                      <option value="HIGH">High</option>
                      <option value="MEDIUM">Medium</option>
                      <option value="LOW">Low</option>
                    </select>
                  </div>
                  <div className="col-6">
                    <label className="form-label small fw-semibold">Category</label>
                    <input
                      type="text"
                      className="form-control form-control-sm"
                      value={incCategory}
                      onChange={(e) => setIncCategory(e.target.value)}
                    />
                  </div>
                </div>

                <div className="mb-3">
                  <label className="form-label small fw-semibold">Description</label>
                  <textarea
                    className="form-control form-control-sm"
                    rows={2}
                    value={incDescription}
                    onChange={(e) => setIncDescription(e.target.value)}
                  />
                </div>

                <div className="mb-3">
                  <label className="form-label small fw-semibold">
                    Initial Investigation Notes (optional)
                  </label>
                  <input
                    type="text"
                    className="form-control form-control-sm"
                    value={incNotes}
                    onChange={(e) => setIncNotes(e.target.value)}
                  />
                </div>

                <div className="form-check mb-3">
                  <input
                    id="inc-assign-me"
                    type="checkbox"
                    className="form-check-input"
                    checked={assignToMe}
                    onChange={(e) => setAssignToMe(e.target.checked)}
                  />
                  <label htmlFor="inc-assign-me" className="form-check-label small">
                    Assign this incident to me
                  </label>
                </div>

                <div className="d-flex justify-content-end gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    onClick={() => setCreateOpen(false)}
                    disabled={creating}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn btn-sm btn-primary cbl-log-upload-btn"
                    disabled={creating}
                  >
                    {creating ? 'Creating...' : 'Create Incident'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default IncidentManagementPage;
