import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  FileText,
  Globe,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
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
import BulkActionToolbar from '../components/common/BulkActionToolbar';
import LogSetListTable from '../components/common/LogSetListTable';
import RecommendationDetailsView from '../components/recommendations/RecommendationDetailsView';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import { useLogSetOverview } from '../hooks/useLogSetOverview';
import {
  bulkRecommendationActionApi,
  fetchGroupedRecommendationsApi,
  fetchRecommendationsApi,
  fetchRecommendationsDistributionApi,
  fetchRecommendationsSummaryApi,
  generateRecommendationsApi,
  updateGroupedRecommendationStatusApi,
} from '../services/api';

const PRIORITY_COLORS = {
  CRITICAL: '#BE123C',
  HIGH: '#EF4444',
  MEDIUM: '#F59E0B',
  LOW: '#3B82F6',
};

function formatCreatedDate(iso) {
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

function getPriorityBadgeClass(priority) {
  const p = String(priority || 'LOW').toUpperCase();
  if (p === 'CRITICAL') return 'is-critical';
  if (p === 'HIGH') return 'is-high';
  if (p === 'MEDIUM') return 'is-medium';
  return 'is-low';
}

function getStatusBadgeClass(status) {
  const s = String(status || 'PENDING').toUpperCase();
  if (s === 'COMPLETED') return 'is-completed';
  if (s === 'IN_PROGRESS') return 'is-processing';
  if (s === 'DISMISSED') return 'is-uploaded';
  return 'is-failed';
}

async function fetchAllLogSetRecommendations(logSetId) {
  const all = [];
  let offset = 0;
  const pageLimit = 100;
  while (true) {
    const res = await fetchRecommendationsApi({
      log_set_id: logSetId,
      limit: pageLimit,
      offset,
    });
    const batch = res?.recommendations || [];
    all.push(...batch);
    const total = Number(res?.total || 0);
    if (batch.length < pageLimit || (total > 0 && all.length >= total)) {
      break;
    }
    offset += pageLimit;
  }
  return all;
}

function RecommendationsPage() {
  const navigate = useNavigate();
  const [selectedRecId, setSelectedRecId] = useState(null);

  const [summary, setSummary] = useState(null);
  const [distribution, setDistribution] = useState([]);
  const [recommendations, setRecommendations] = useState([]);
  const [logSetRecs, setLogSetRecs] = useState([]);
  const [workflowSteps, setWorkflowSteps] = useState([]);
  const [totalRecommendations, setTotalRecommendations] = useState(0);
  const [actionNote, setActionNote] = useState('');
  const [savingAction, setSavingAction] = useState(false);
  const [lastUpdated, setLastUpdated] = useState('');

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingList, setLoadingList] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [genMessage, setGenMessage] = useState('');

  const { settings } = useSettings();
  const { activeLogSetId } = useLogSet();
  const [inspectedLogSet, setInspectedLogSet] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebouncedValue(searchQuery, 280);
  const [priorityFilter, setPriorityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('priority');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);
  const [selectedIds, setSelectedIds] = useState([]);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkResult, setBulkResult] = useState(null);

  const pageSize = Number(settings?.application?.table_page_size || 25);
  const logSetList = useLogSetOverview({ pageSize, activeLogSetId });
  const scopedLogSetId = inspectedLogSet?.id || activeLogSetId || null;

  useEffect(() => {
    setSelectedIds([]);
  }, [debouncedSearch, priorityFilter, statusFilter, page]);

  useEffect(() => {
    if (!inspectedLogSet?.id) {
      setLogSetRecs([]);
      return;
    }
    let cancelled = false;
    fetchAllLogSetRecommendations(inspectedLogSet.id)
      .then((items) => {
        if (!cancelled) {
          setLogSetRecs(items);
        }
      })
      .catch(() => {
        if (!cancelled) setLogSetRecs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [inspectedLogSet?.id]);

  const completeLogSetRecommendation = useMemo(() => {
    const items = logSetRecs.length > 0 ? logSetRecs : recommendations;
    if (!items || items.length === 0) return null;

    const prioRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    let topPriority = 'LOW';
    const statuses = new Set();
    const titles = [];
    const categories = [];
    const actions = [];
    const steps = [];
    const prevention = [];
    const seenTitle = new Set();
    const seenCat = new Set();
    const seenAct = new Set();
    const seenStep = new Set();
    const seenPrev = new Set();

    for (const item of items) {
      const p = String(item.priority || 'LOW').toUpperCase();
      if ((prioRank[p] || 0) > (prioRank[topPriority] || 0)) topPriority = p;
      if (item.status) statuses.add(String(item.status).toUpperCase());
      if (item.title && !seenTitle.has(item.title)) {
        seenTitle.add(item.title);
        titles.push(item.title);
      }
      if (item.category && !seenCat.has(item.category)) {
        seenCat.add(item.category);
        categories.push(item.category);
      }
      for (const act of item.recommended_actions || []) {
        if (act && !seenAct.has(act)) {
          seenAct.add(act);
          actions.push(act);
        }
      }
      for (const st of item.investigation_steps || []) {
        if (st && !seenStep.has(st)) {
          seenStep.add(st);
          steps.push(st);
        }
      }
      for (const pv of item.prevention_guidance || []) {
        if (pv && !seenPrev.has(pv)) {
          seenPrev.add(pv);
          prevention.push(pv);
        }
      }
    }

    let overallStatus = 'PENDING';
    if (statuses.size === 1) {
      overallStatus = Array.from(statuses)[0];
    } else if (statuses.has('IN_PROGRESS')) {
      overallStatus = 'IN_PROGRESS';
    } else if (statuses.has('PENDING')) {
      overallStatus = 'PENDING';
    }

    const statusLabelMap = {
      PENDING: 'Pending',
      IN_PROGRESS: 'In Progress',
      COMPLETED: 'Completed',
      DISMISSED: 'Dismissed',
    };

    return {
      priority: topPriority,
      priorityLabel: topPriority.charAt(0) + topPriority.slice(1).toLowerCase(),
      status: overallStatus,
      statusLabel: statusLabelMap[overallStatus] || overallStatus,
      categories,
      titles,
      actions,
      steps,
      prevention,
      totalFindings: items.length,
    };
  }, [logSetRecs, recommendations]);

  const loadOverview = useCallback(async () => {
    setLoadingOverview(true);
    try {
      const [sumData, distData] = await Promise.all([
        fetchRecommendationsSummaryApi(scopedLogSetId),
        fetchRecommendationsDistributionApi(scopedLogSetId),
      ]);
      setSummary(sumData);
      setDistribution(distData?.distribution || []);
      setLastUpdated(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load recommendation summary.'
      );
    } finally {
      setLoadingOverview(false);
    }
  }, [scopedLogSetId]);

  const loadRecommendations = useCallback(async (signal) => {
    if (!inspectedLogSet?.id) {
      setLoadingList(false);
      return;
    }
    setLoadingList(true);
    setErrorMessage('');
    try {
      const data = await fetchRecommendationsApi(
        {
          q: debouncedSearch,
          priority: priorityFilter,
          status: statusFilter,
          sort_by: sortBy,
          sort_dir: sortDir,
          limit: pageSize,
          offset: page * pageSize,
          log_set_id: inspectedLogSet.id,
        },
        { signal }
      );
      setRecommendations(data.recommendations || []);
      setTotalRecommendations(Number(data.total || 0));
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load recommendations.'
      );
    } finally {
      setLoadingList(false);
    }
  }, [debouncedSearch, priorityFilter, statusFilter, sortBy, sortDir, page, pageSize, inspectedLogSet?.id]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    const controller = new AbortController();
    loadRecommendations(controller.signal);
    return () => controller.abort();
  }, [loadRecommendations]);

  const handleGenerate = async () => {
    if (generating) return;
    setGenerating(true);
    setErrorMessage('');
    setGenMessage('');
    try {
      const res = await generateRecommendationsApi();
      setGenMessage(res.message || 'Recommendations updated.');
      await Promise.all([loadOverview(), loadRecommendations()]);
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Failed to generate recommendations.'
      );
    } finally {
      setGenerating(false);
    }
  };

  if (selectedRecId) {
    return (
      <RecommendationDetailsView
        recommendationId={selectedRecId}
        onBack={() => {
          setSelectedRecId(null);
          loadOverview();
          loadRecommendations();
        }}
      />
    );
  }

  const handleBulkStatus = async (targetStatus) => {
    if (bulkBusy || selectedIds.length === 0) return;
    setBulkBusy(true);
    setErrorMessage('');
    setBulkResult(null);
    try {
      const res = await bulkRecommendationActionApi({
        recommendation_ids: selectedIds,
        status: targetStatus,
      });
      setBulkResult(res);
      setSelectedIds([]);
      await Promise.all([loadOverview(), loadRecommendations()]);
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to apply bulk recommendation action.'
      );
    } finally {
      setBulkBusy(false);
    }
  };

  const pageRowIds = recommendations.map((r) => r.id || r.recommendation_id).filter(Boolean);
  const allPageSelected =
    pageRowIds.length > 0 && pageRowIds.every((id) => selectedIds.includes(id));

  const toggleSelectAllPage = () => {
    if (allPageSelected) {
      setSelectedIds((prev) => prev.filter((id) => !pageRowIds.includes(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...pageRowIds])));
    }
  };

  const toggleRowSelection = (recId) => {
    setSelectedIds((prev) =>
      prev.includes(recId) ? prev.filter((id) => id !== recId) : [...prev, recId]
    );
  };

  const totalPages = Math.max(1, Math.ceil(totalRecommendations / pageSize));

  const summaryCards = [
    {
      label: 'Total Logs',
      value: Number(
        summary?.total_logs ?? summary?.total_recommendations ?? 0
      ).toLocaleString(),
      sub: 'Analyzed log records',
      icon: FileText,
      tone: 'is-purple',
    },
    {
      label: 'Total IPs',
      value: Number(summary?.total_ips ?? 0).toLocaleString(),
      sub: 'Unique IP addresses',
      icon: Globe,
      tone: 'is-amber',
    },
    {
      label: 'Critical',
      value: Number(summary?.critical_count || 0).toLocaleString(),
      sub: 'Immediate SOC escalation',
      icon: ShieldAlert,
      tone: 'is-rose',
    },
    {
      label: 'Pending',
      value: Number(
        summary?.pending_log_sets ?? summary?.pending_actions ?? 0
      ).toLocaleString(),
      sub: 'Pending until analyst marks',
      icon: Clock,
      tone: 'is-emerald',
    },
  ];

  return (
    <div className="cbl-recommendations-page">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Recommendations</h1>
          <p className="cbl-dash-welcome-sub">
            Review security recommendations and take appropriate actions based on detected threats and risk assessments.
          </p>
          {lastUpdated ? (
            <div className="small text-secondary mt-1">
              Last updated at {lastUpdated}
            </div>
          ) : null}
        </div>
      </div>

      {genMessage ? (
        <div className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-4 small">
          <CheckCircle2 size={16} />
          <span>{genMessage}</span>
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
              loadOverview();
              loadRecommendations();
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
        <h2 className="cbl-dash-card-title mb-3">Priority Distribution</h2>
        {loadingOverview ? (
          <div className="cbl-dash-skeleton" style={{ height: '180px' }} />
        ) : (
          <div style={{ width: '100%', height: 190 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" vertical={false} />
                <XAxis dataKey="priority" tick={{ fontSize: 12, fill: '#11152E' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                <Tooltip />
                <Bar dataKey="count" radius={[8, 8, 0, 0]} maxBarSize={56}>
                  {distribution.map((entry) => (
                    <Cell
                      key={entry.key}
                      fill={PRIORITY_COLORS[entry.key] || '#623BFF'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {!inspectedLogSet ? (
        <LogSetListTable
          title="Recommendation Log Sets"
          columns={[
            { key: 'name', label: 'Log Set Name', className: 'fw-semibold' },
            {
              key: 'total_recommendations',
              label: 'Total Recommendations',
              render: (r) => Number(r.recommendations?.total_recommendations || 0).toLocaleString(),
            },
            { key: 'critical', label: 'Critical Priority', render: (r) => Number(r.recommendations?.critical || 0).toLocaleString() },
            { key: 'high', label: 'High Priority', render: (r) => Number(r.recommendations?.high || 0).toLocaleString() },
            { key: 'medium', label: 'Medium Priority', render: (r) => Number(r.recommendations?.medium || 0).toLocaleString() },
            { key: 'low', label: 'Low Priority', render: (r) => Number(r.recommendations?.low || 0).toLocaleString() },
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
            { value: 'COMPLETED', label: 'Completed' },
            { value: 'PROCESSING', label: 'Processing' },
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
          emptyTitle="No Log Sets found for Recommendations."
          emptySubtitle="Upload security logs in Log Analysis to generate recommendations for a Log Set."
        />
      ) : (
      <>
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
        <div className="d-flex flex-wrap align-items-center gap-2">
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
          <h2 className="cbl-dash-card-title mb-0">{inspectedLogSet.name}</h2>
          <span className="badge bg-light text-secondary border">
            {totalRecommendations} recommendation(s)
          </span>
        </div>
      </div>

      <div className="row g-3 align-items-start">
        <div className="col-12 col-lg-5">
          <div className="cbl-dash-card h-100">
            <h2 className="cbl-dash-card-title mb-1">Recommendation Action</h2>
            <p className="small text-secondary mb-3">
              Apply analyst triage notes and status to the complete Log Set{' '}
              <strong className="text-dark">{inspectedLogSet.name}</strong>.
            </p>

            <div className="mb-3">
              <label
                htmlFor="logset-rec-analyst-notes"
                className="form-label small fw-semibold text-secondary"
              >
                Analyst Notes
              </label>
              <textarea
                id="logset-rec-analyst-notes"
                className="form-control form-control-sm"
                rows={4}
                placeholder="Record triage notes or mitigation outcome for this Log Set..."
                value={actionNote}
                onChange={(e) => setActionNote(e.target.value)}
              />
            </div>

            <div className="d-flex flex-wrap gap-2">
              {['IN_PROGRESS', 'COMPLETED', 'DISMISSED'].map((targetStatus) => {
                const label =
                  targetStatus === 'IN_PROGRESS'
                    ? 'Mark as In Progress'
                    : targetStatus === 'COMPLETED'
                      ? 'Mark as Completed'
                      : 'Dismiss';
                const btnClass =
                  targetStatus === 'COMPLETED'
                    ? 'btn-success'
                    : targetStatus === 'IN_PROGRESS'
                      ? 'btn-outline-primary'
                      : 'btn-outline-secondary';
                return (
                  <button
                    key={targetStatus}
                    type="button"
                    className={`btn btn-sm ${btnClass}`}
                    disabled={savingAction || totalRecommendations === 0}
                    onClick={async () => {
                      if (!inspectedLogSet?.id || savingAction) return;
                      setSavingAction(true);
                      setErrorMessage('');
                      try {
                        const allItems = await fetchAllLogSetRecommendations(
                          inspectedLogSet.id
                        );
                        const ids = (allItems.length > 0 ? allItems : recommendations)
                          .map((r) => r.id)
                          .filter(Boolean);
                        if (ids.length > 0) {
                          let lastRes = null;
                          let totalSucceeded = 0;
                          let totalFailed = 0;
                          for (let i = 0; i < ids.length; i += 500) {
                            const chunk = ids.slice(i, i + 500);
                            const res = await bulkRecommendationActionApi({
                              recommendation_ids: chunk,
                              status: targetStatus,
                              analyst_notes: actionNote.trim() || undefined,
                            });
                            lastRes = res;
                            totalSucceeded += Number(res?.succeeded_count || 0);
                            totalFailed += Number(res?.failed_count || 0);
                          }
                          if (lastRes) {
                            setBulkResult({
                              ...lastRes,
                              succeeded_count: totalSucceeded,
                              failed_count: totalFailed,
                            });
                          }
                        }
                        setActionNote('');
                        const refreshedAll = await fetchAllLogSetRecommendations(
                          inspectedLogSet.id
                        );
                        setLogSetRecs(refreshedAll);
                        await Promise.all([
                          loadOverview(),
                          loadRecommendations(),
                          logSetList.refresh?.(),
                        ]);
                      } catch (err) {
                        setErrorMessage(
                          err?.response?.data?.message ||
                            err?.message ||
                            'Failed to apply recommendation action.'
                        );
                      } finally {
                        setSavingAction(false);
                      }
                    }}
                  >
                    {savingAction ? 'Updating...' : label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="cbl-dash-card mt-3">
            <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-2">
              <h2 className="cbl-dash-card-title mb-0">
                Complete Log Set Recommendation
              </h2>
              {completeLogSetRecommendation ? (
                <div className="d-flex align-items-center gap-1">
                  <span
                    className={`cbl-dash-severity-pill ${getPriorityBadgeClass(
                      completeLogSetRecommendation.priority
                    )}`}
                  >
                    {completeLogSetRecommendation.priorityLabel}
                  </span>
                  <span
                    className={`cbl-dash-severity-pill ${getStatusBadgeClass(
                      completeLogSetRecommendation.status
                    )}`}
                  >
                    {completeLogSetRecommendation.statusLabel}
                  </span>
                </div>
              ) : null}
            </div>

            {!completeLogSetRecommendation ? (
              <p className="small text-secondary mb-0">
                No recommendations generated for this Log Set yet.
              </p>
            ) : (
              <>
                <p className="small text-secondary mb-3">
                  Consolidated guidance across{' '}
                  <strong>{completeLogSetRecommendation.totalFindings}</strong>{' '}
                  detected event(s) in{' '}
                  <strong className="text-dark">{inspectedLogSet.name}</strong>
                  {completeLogSetRecommendation.categories.length > 0
                    ? ` (${completeLogSetRecommendation.categories.join(', ')})`
                    : ''}
                  .
                </p>

                {completeLogSetRecommendation.actions.length > 0 ? (
                  <div className="mb-3">
                    <h3 className="small fw-bold text-secondary text-uppercase mb-2">
                      Recommended Actions
                    </h3>
                    <ol className="small ps-3 mb-0 d-flex flex-column gap-1">
                      {completeLogSetRecommendation.actions.map((act, idx) => (
                        <li key={idx}>{act}</li>
                      ))}
                    </ol>
                  </div>
                ) : null}

                {completeLogSetRecommendation.steps.length > 0 ? (
                  <div className="mb-3">
                    <h3 className="small fw-bold text-secondary text-uppercase mb-2">
                      Investigation Steps
                    </h3>
                    <ol className="small ps-3 mb-0 d-flex flex-column gap-1 text-secondary">
                      {completeLogSetRecommendation.steps.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ol>
                  </div>
                ) : null}

                {completeLogSetRecommendation.prevention.length > 0 ? (
                  <div>
                    <h3 className="small fw-bold text-secondary text-uppercase mb-2">
                      Prevention Guidance
                    </h3>
                    <ul className="small ps-3 mb-0 d-flex flex-column gap-1 text-secondary">
                      {completeLogSetRecommendation.prevention.map((pv, idx) => (
                        <li key={idx}>{pv}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </>
            )}
          </div>
        </div>

        <div className="col-12 col-lg-7">
          <div className="cbl-dash-card">
            <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
              <h2 className="cbl-dash-card-title mb-0">Logs in {inspectedLogSet.name}</h2>
              <span className="small text-secondary">
                {totalRecommendations} flagged log(s)
              </span>
            </div>

        <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
          <div className="cbl-log-filter-search" style={{ minWidth: '220px' }}>
            <Search size={14} className="cbl-log-filter-icon" />
            <input
              type="search"
              className="form-control form-control-sm ps-4"
              placeholder="Search title, event, IP..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(0);
              }}
              aria-label="Search recommendations"
            />
          </div>

          <div className="d-flex flex-wrap align-items-center gap-2">
            <select
              className="form-select form-select-sm"
              style={{ width: 'auto' }}
              value={priorityFilter}
              onChange={(e) => {
                setPriorityFilter(e.target.value);
                setPage(0);
              }}
              aria-label="Filter by priority"
            >
              <option value="ALL">All Priorities</option>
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
              <option value="PENDING">Pending</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="COMPLETED">Completed</option>
              <option value="DISMISSED">Dismissed</option>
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
              aria-label="Sort recommendations"
            >
              <option value="priority:desc">Highest Priority</option>
              <option value="priority:asc">Lowest Priority</option>
              <option value="created_at:desc">Newest First</option>
              <option value="created_at:asc">Oldest First</option>
            </select>
          </div>
        </div>

        {bulkResult ? (
          <div
            className={`alert ${
              bulkResult.failed_count > 0 ? 'alert-warning' : 'alert-success'
            } rounded-4 mb-3 small d-flex align-items-center justify-content-between gap-2`}
            role="status"
          >
            <span>
              Bulk recommendation update ({bulkResult.status}):{' '}
              <strong>{bulkResult.succeeded_count}</strong> succeeded,{' '}
              <strong>{bulkResult.failed_count}</strong> failed.
            </span>
            <button
              type="button"
              className="btn-close btn-sm"
              aria-label="Dismiss bulk result"
              onClick={() => setBulkResult(null)}
            />
          </div>
        ) : null}

        {selectedIds.length > 0 ? (
          <div
            className="cbl-dash-card mb-3 py-2 px-3 border border-primary border-opacity-25 bg-light d-flex flex-wrap align-items-center justify-content-between gap-2"
            role="region"
            aria-label="Recommendation bulk actions"
          >
            <div className="d-flex align-items-center gap-2">
              <span className="badge rounded-pill text-bg-primary px-3 py-2">
                {selectedIds.length} selected
              </span>
            </div>
            <div className="d-flex flex-wrap align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-primary"
                disabled={bulkBusy}
                onClick={() => handleBulkStatus('IN_PROGRESS')}
              >
                {bulkBusy ? 'Updating...' : 'Mark In Progress'}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-success"
                disabled={bulkBusy}
                onClick={() => handleBulkStatus('COMPLETED')}
              >
                Mark Completed
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-danger"
                disabled={bulkBusy}
                onClick={() => handleBulkStatus('DISMISSED')}
              >
                Dismiss
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={bulkBusy}
                onClick={() => setSelectedIds([])}
              >
                Clear
              </button>
            </div>
          </div>
        ) : null}

        {loadingList ? (
          <div className="cbl-dash-skeleton" style={{ height: '200px' }} />
        ) : recommendations.length === 0 ? (
          <div className="text-center py-4 text-secondary">
            <p className="fw-medium mb-1">No security recommendations found.</p>
            <p className="small mb-0">
              Run Threat Detection on processed logs or click{' '}
              <strong>Generate Recommendations</strong> above.
            </p>
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="cbl-dash-table">
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th>Log Activity</th>
                    <th>Severity</th>
                    <th>Category</th>
                    <th>Log File</th>
                    <th>Timestamp</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {recommendations.map((item) => {
                    const rowId = item.id || item.recommendation_id;
                    return (
                    <tr
                      key={rowId}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelectedRecId(item.id)}
                    >
                      <td className="small fw-semibold text-nowrap">
                        {item.source_ip || '—'}
                      </td>
                      <td className="small">{item.related_event || '—'}</td>
                      <td>
                        <span
                          className={`cbl-dash-severity-pill ${getPriorityBadgeClass(
                            item.priority
                          )}`}
                        >
                          {item.priority_label}
                        </span>
                      </td>
                      <td className="small text-secondary">{item.category}</td>
                      <td className="small text-secondary">
                        {item.source_log_file || inspectedLogSet.name}
                      </td>
                      <td className="text-nowrap small">
                        {item.model_findings?.event_timestamp || formatCreatedDate(item.created_at)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-link btn-sm p-0 text-primary fw-semibold text-decoration-none"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedRecId(item.id);
                          }}
                        >
                          View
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
                Showing {recommendations.length} of {totalRecommendations}{' '}
                recommendation(s)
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
        </div>
      </div>
      </>
      )}
    </div>
  );
}

export default RecommendationsPage;
