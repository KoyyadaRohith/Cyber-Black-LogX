import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  Flame,
  Gauge,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import LogSetListTable from '../components/common/LogSetListTable';
import RiskAssessmentDetailsView from '../components/risk/RiskAssessmentDetailsView';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import { useLogSetOverview } from '../hooks/useLogSetOverview';
import {
  fetchRiskAssessmentDistributionApi,
  fetchRiskAssessmentResultsApi,
  fetchRiskAssessmentSummaryApi,
} from '../services/api';

const RISK_COLORS = {
  HIGH: '#EF4444',
  MEDIUM: '#F59E0B',
  LOW: '#3B82F6',
};

function formatAssessedAt(iso) {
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

function getRiskBadgeClass(riskLevel) {
  const r = String(riskLevel || 'LOW').toUpperCase();
  if (r === 'CRITICAL') return 'is-critical';
  if (r === 'HIGH') return 'is-high';
  if (r === 'MEDIUM') return 'is-medium';
  return 'is-low';
}

function RiskAssessmentPage() {
  const [selectedAssessmentId, setSelectedAssessmentId] = useState(null);

  const [summary, setSummary] = useState(null);
  const [distribution, setDistribution] = useState(null);
  const [results, setResults] = useState([]);
  const [totalResults, setTotalResults] = useState(0);

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingResults, setLoadingResults] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  const { settings } = useSettings();
  const { activeLogSetId } = useLogSet();
  const [inspectedLogSet, setInspectedLogSet] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebouncedValue(searchQuery, 280);
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [methodFilter, setMethodFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('risk_score');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);

  const pageSize = Number(settings?.application?.table_page_size || 25);
  const logSetList = useLogSetOverview({ pageSize, activeLogSetId });
  const scopedLogSetId = inspectedLogSet?.id || activeLogSetId || null;

  const loadOverview = useCallback(async () => {
    setLoadingOverview(true);
    try {
      const [sumData, distData] = await Promise.all([
        fetchRiskAssessmentSummaryApi(scopedLogSetId),
        fetchRiskAssessmentDistributionApi(scopedLogSetId),
      ]);
      setSummary(sumData);
      setDistribution(distData);
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load risk assessment overview.'
      );
    } finally {
      setLoadingOverview(false);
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
      const data = await fetchRiskAssessmentResultsApi(
        {
          search: debouncedSearch,
          risk_level: riskFilter,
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
          'Unable to load risk assessment results.'
      );
    } finally {
      setLoadingResults(false);
    }
  }, [debouncedSearch, riskFilter, methodFilter, sortBy, sortDir, page, pageSize, inspectedLogSet?.id]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    const controller = new AbortController();
    loadResults(controller.signal);
    return () => controller.abort();
  }, [loadResults]);

  const donutData = useMemo(() => {
    const items = distribution?.severity_distribution || [];
    const total = Number(distribution?.total || 0);
    if (total === 0) {
      return [{ name: 'No Events', count: 1, color: '#E5E7EB', isEmpty: true }];
    }
    return items
      .filter((i) => i.count > 0)
      .map((i) => ({ ...i, color: RISK_COLORS[i.key] || '#623BFF' }));
  }, [distribution]);

  if (selectedAssessmentId) {
    return (
      <RiskAssessmentDetailsView
        assessmentId={selectedAssessmentId}
        onBack={() => setSelectedAssessmentId(null)}
      />
    );
  }

  const totalPages = Math.max(1, Math.ceil(totalResults / pageSize));

  const summaryCards = [
    {
      label: 'Total Assessed Events',
      value: Number(summary?.total_assessed || 0).toLocaleString(),
      sub: 'Automated risk classification',
      icon: Gauge,
      tone: 'is-purple',
    },
    {
      label: 'High Risk',
      value: Number(summary?.high_risk_count || 0).toLocaleString(),
      sub: `${Number(summary?.critical_count || 0)} Critical, ${Number(
        summary?.high_only_count || 0
      )} High`,
      icon: Flame,
      tone: 'is-rose',
    },
    {
      label: 'Medium Risk',
      value: Number(summary?.medium_risk_count || 0).toLocaleString(),
      sub: 'Queued for SOC triage',
      icon: AlertTriangle,
      tone: 'is-amber',
    },
    {
      label: 'Low Risk',
      value: Number(summary?.low_risk_count || 0).toLocaleString(),
      sub: 'Baseline telemetry',
      icon: ShieldCheck,
      tone: 'is-emerald',
    },
  ];

  return (
    <div className="cbl-risk-assessment-page">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Risk Assessment</h1>
          <p className="cbl-dash-welcome-sub">
            Evaluate detected security events, understand risk factors, and prioritize threats based on their severity.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-2 rounded-3"
          onClick={() => {
            loadOverview();
            loadResults();
          }}
          disabled={loadingOverview || loadingResults}
        >
          <RefreshCw size={14} />
          <span>Refresh</span>
        </button>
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
              loadResults();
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

      <div className="row g-3 mb-4">
        <div className="col-12 col-lg-6">
          <div className="cbl-dash-card h-100 d-flex flex-column justify-content-between">
            <h2 className="cbl-dash-card-title mb-3">Risk Score Distribution</h2>
            {loadingOverview ? (
              <div className="cbl-dash-skeleton" style={{ height: '210px' }} />
            ) : (
              <div className="d-flex flex-wrap align-items-center justify-content-center gap-4 my-auto">
                <div className="cbl-dash-donut-wrap">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={donutData}
                        dataKey="count"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={54}
                        outerRadius={76}
                        paddingAngle={Number(distribution?.total || 0) > 0 ? 3 : 0}
                        stroke="none"
                      >
                        {donutData.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="cbl-dash-donut-center">
                    <span className="cbl-dash-donut-total">
                      {Number(distribution?.total || 0).toLocaleString()}
                    </span>
                    <span className="cbl-dash-donut-caption">Assessed</span>
                  </div>
                </div>

                <div className="cbl-dash-legend-list">
                  {(distribution?.severity_distribution || []).map((item) => (
                    <div key={item.key} className="cbl-dash-legend-row">
                      <div className="d-flex align-items-center gap-2">
                        <span
                          className="cbl-dash-legend-dot"
                          style={{ backgroundColor: RISK_COLORS[item.key] }}
                        />
                        <span className="fw-semibold text-dark">{item.name}</span>
                      </div>
                      <span className="text-secondary fw-semibold">
                        {item.count.toLocaleString()} ({item.percentage}%)
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        <div className="col-12 col-lg-6">
          <div className="cbl-dash-card h-100">
            <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
              <h2 className="cbl-dash-card-title">Risk Score Overview</h2>
              <span className="small text-secondary">
                ML Suspicion Score Tiers (0–100)
              </span>
            </div>
            {loadingOverview ? (
              <div className="cbl-dash-skeleton" style={{ height: '210px' }} />
            ) : (
              <div style={{ width: '100%', height: 215 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={distribution?.score_bands || []}
                    layout="vertical"
                    margin={{ left: 20, right: 20 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                    <YAxis
                      type="category"
                      dataKey="range"
                      width={135}
                      tick={{ fontSize: 11, fill: '#11152E' }}
                    />
                    <Tooltip />
                    <Bar dataKey="count" radius={[0, 6, 6, 0]}>
                      {(distribution?.score_bands || []).map((band) => (
                        <Cell
                          key={band.range}
                          fill={
                            band.severity === 'High'
                              ? '#EF4444'
                              : band.severity === 'Medium'
                                ? '#F59E0B'
                                : '#623BFF'
                          }
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>
      </div>

      {!inspectedLogSet ? (
        <LogSetListTable
          title="Risk Assessment Log Sets"
          columns={[
            { key: 'name', label: 'Log Set Name', className: 'fw-semibold' },
            {
              key: 'total_records',
              label: 'Total Records',
              render: (r) => Number(r.risk_assessment?.total_records ?? r.total_records ?? 0).toLocaleString(),
            },
            {
              key: 'risk_score',
              label: 'Risk Score',
              render: (r) => (
                <span className="fw-semibold">
                  {Number(r.risk_assessment?.risk_score || 0).toFixed(1)}
                </span>
              ),
            },
            {
              key: 'risk_level',
              label: 'Risk Level',
              render: (r) => {
                const lvl = r.risk_assessment?.risk_level || 'LOW';
                return (
                  <span className={`cbl-td-sev-badge ${getRiskBadgeClass(lvl)}`}>
                    {lvl}
                  </span>
                );
              },
            },
            { key: 'critical', label: 'Critical', render: (r) => Number(r.risk_assessment?.critical || 0).toLocaleString() },
            { key: 'high', label: 'High', render: (r) => Number(r.risk_assessment?.high || 0).toLocaleString() },
            { key: 'medium', label: 'Medium', render: (r) => Number(r.risk_assessment?.medium || 0).toLocaleString() },
            { key: 'low', label: 'Low', render: (r) => Number(r.risk_assessment?.low || 0).toLocaleString() },
          ]}
          rows={logSetList.rows}
          total={logSetList.total}
          loading={logSetList.loading}
          error={logSetList.error}
          search={logSetList.search}
          onSearchChange={logSetList.setSearch}
          statusFilter={logSetList.statusFilter}
          statusOptions={[
            { value: 'ALL', label: 'All Risk Levels' },
            { value: 'CRITICAL', label: 'Critical' },
            { value: 'HIGH', label: 'High' },
            { value: 'MEDIUM', label: 'Medium' },
            { value: 'LOW', label: 'Low' },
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
            setPage(0);
          }}
          emptyTitle="No Log Sets found for Risk Assessment."
          emptySubtitle="Upload security logs in Log Analysis to assess Log Set risk."
        />
      ) : (
      <div className="cbl-dash-card">
        <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
          <div className="d-flex align-items-center gap-2">
            <button
              type="button"
              className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
              onClick={() => {
                setInspectedLogSet(null);
                setPage(0);
              }}
            >
              <ArrowLeft size={14} />
              <span>Back to Log Sets</span>
            </button>
            <h2 className="cbl-dash-card-title mb-0">{inspectedLogSet.name} — Risk Results</h2>
          </div>

          <div className="d-flex flex-wrap align-items-center gap-2">
            <div className="cbl-log-filter-search" style={{ minWidth: '210px' }}>
              <Search size={14} className="cbl-log-filter-icon" />
              <input
                type="search"
                className="form-control form-control-sm ps-4"
                placeholder="Search event, IP, method..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(0);
                }}
                aria-label="Search risk assessment results"
              />
            </div>

            <select
              className="form-select form-select-sm"
              style={{ width: 'auto' }}
              value={riskFilter}
              onChange={(e) => {
                setRiskFilter(e.target.value);
                setPage(0);
              }}
              aria-label="Filter by risk level"
            >
              <option value="ALL">All Risk Levels</option>
              <option value="HIGH_CRITICAL">High &amp; Critical</option>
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
              aria-label="Sort risk assessment results"
            >
              <option value="risk_score:desc">Highest Risk Score</option>
              <option value="risk_score:asc">Lowest Risk Score</option>
              <option value="assessed_at:desc">Latest Assessment</option>
              <option value="assessed_at:asc">Oldest Assessment</option>
            </select>
          </div>
        </div>

        {loadingResults ? (
          <div className="cbl-dash-skeleton" style={{ height: '200px' }} />
        ) : results.length === 0 ? (
          <div className="text-center py-4 text-secondary">
            <p className="fw-medium mb-1">No risk assessment results found.</p>
            <p className="small mb-0">
              Upload logs in Log Analysis or run Threat Detection to evaluate security events.
            </p>
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="cbl-dash-table">
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Source IP</th>
                    <th>Risk Score</th>
                    <th>Risk Level</th>
                    <th>Detection Method</th>
                    <th>Assessed At</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((item) => (
                    <tr
                      key={item.id || item.detection_id}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelectedAssessmentId(item.id || item.detection_id)}
                    >
                      <td className="fw-medium">{item.event}</td>
                      <td className="text-nowrap">{item.source_ip || '—'}</td>
                      <td className="fw-bold">{item.risk_score}</td>
                      <td>
                        <span
                          className={`cbl-dash-severity-pill ${getRiskBadgeClass(
                            item.risk_level
                          )}`}
                        >
                          {item.risk_label}
                        </span>
                      </td>
                      <td className="small text-secondary">{item.detection_method}</td>
                      <td className="text-nowrap">{formatAssessedAt(item.assessed_at)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-link p-0 text-decoration-none fw-semibold"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedAssessmentId(item.id || item.detection_id);
                          }}
                        >
                          View Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="d-flex align-items-center justify-content-between mt-3 pt-2 border-top">
              <span className="small text-secondary">
                Showing {results.length} of {totalResults} assessment(s)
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
      )}
    </div>
  );
}

export default RiskAssessmentPage;
