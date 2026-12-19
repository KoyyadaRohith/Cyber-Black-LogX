import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  AlertTriangle,
  Cpu,
  FileBarChart,
  FileText,
  Flame,
  RefreshCw,
  ShieldAlert,
  UploadCloud,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useLogSet } from '../context/LogSetContext';
import { useAuth } from '../hooks/useAuth';
import { useDashboardShell } from '../components/layout/DashboardLayout';
import {
  fetchDashboardRecentAlerts,
  fetchDashboardRiskDistribution,
  fetchDashboardSummary,
  fetchDashboardTimeline,
} from '../services/api';

const RANGE_OPTIONS = [
  { value: '24h', label: 'Last 24 Hours' },
  { value: '7d', label: 'Last 7 Days' },
  { value: '30d', label: 'Last 30 Days' },
];

const SEVERITY_COLORS = {
  High: '#EF4444',
  Medium: '#F59E0B',
  Low: '#3B82F6',
};

function formatEventTime(isoString) {
  if (!isoString) return '—';
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return '—';
  return parsed.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function getSeverityBadgeClass(riskLevel) {
  const normalized = String(riskLevel || 'LOW').toUpperCase();
  if (normalized === 'CRITICAL') return 'is-critical';
  if (normalized === 'HIGH') return 'is-high';
  if (normalized === 'MEDIUM') return 'is-medium';
  return 'is-low';
}

function formatSeverityLabel(riskLevel) {
  const normalized = String(riskLevel || 'LOW').toUpperCase();
  return normalized.charAt(0) + normalized.slice(1).toLowerCase();
}

function ActivityTooltip({ active, payload, label }) {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0]?.payload || {};
  return (
    <div
      style={{
        background: '#11152E',
        color: '#FFFFFF',
        padding: '0.5rem 0.75rem',
        borderRadius: '10px',
        fontSize: '0.78rem',
        boxShadow: '0 8px 20px rgba(17, 21, 46, 0.25)',
      }}
    >
      <div style={{ fontWeight: 700 }}>
        {Number(point.events || 0).toLocaleString()} Events at {label}
      </div>
      <div style={{ color: '#C7C2F0', marginTop: '2px' }}>
        {Number(point.threats || 0).toLocaleString()} Threat
        {Number(point.threats || 0) === 1 ? '' : 's'} flagged
      </div>
    </div>
  );
}

function DashboardPage() {
  const { user, profile } = useAuth();
  const { activeLogSetId } = useLogSet();
  const { searchQuery, setPendingAlertsCount } = useDashboardShell();

  const [timeRange, setTimeRange] = useState('24h');
  const [summary, setSummary] = useState(null);
  const [timelineState, setTimelineState] = useState({
    range: '24h',
    has_activity: false,
    timeline: [],
  });
  const [riskDistribution, setRiskDistribution] = useState({
    LOW: 0,
    MEDIUM: 0,
    HIGH: 0,
    CRITICAL: 0,
  });
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [loadingOverview, setLoadingOverview] = useState(true);
  const [loadingTimeline, setLoadingTimeline] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  const analystName =
    profile?.full_name ||
    user?.user_metadata?.full_name ||
    profile?.username ||
    user?.email?.split('@')[0] ||
    'Analyst';

  const loadOverviewData = useCallback(async () => {
    setLoadingOverview(true);
    setErrorMessage('');
    try {
      const [summaryRes, riskRes, alertsRes] = await Promise.all([
        fetchDashboardSummary(activeLogSetId || null),
        fetchDashboardRiskDistribution(activeLogSetId || null),
        fetchDashboardRecentAlerts(8, activeLogSetId || null),
      ]);

      setSummary(summaryRes);
      setPendingAlertsCount(summaryRes?.pending_review_alerts ?? 0);
      setRiskDistribution(
        riskRes || { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 }
      );
      setRecentAlerts(alertsRes?.alerts || []);
    } catch (error) {
      setErrorMessage(
        error?.response?.data?.message ||
          error?.message ||
          'Unable to load dashboard telemetry from the server.'
      );
    } finally {
      setLoadingOverview(false);
    }
  }, [setPendingAlertsCount, activeLogSetId]);

  const loadTimeline = useCallback(async (selectedRange) => {
    setLoadingTimeline(true);
    try {
      const timelineRes = await fetchDashboardTimeline(selectedRange, activeLogSetId || null);
      setTimelineState({
        range: timelineRes?.range || selectedRange,
        has_activity: Boolean(timelineRes?.has_activity),
        timeline: timelineRes?.timeline || [],
      });
    } catch (error) {
      setErrorMessage((prev) =>
        prev ||
        error?.response?.data?.message ||
        'Unable to load security activity timeline.'
      );
    } finally {
      setLoadingTimeline(false);
    }
  }, [activeLogSetId]);

  useEffect(() => {
    loadOverviewData();
  }, [loadOverviewData]);

  useEffect(() => {
    loadTimeline(timeRange);
  }, [timeRange, loadTimeline]);

  const severityBreakdown = useMemo(() => {
    const highCount =
      Number(riskDistribution.HIGH || 0) + Number(riskDistribution.CRITICAL || 0);
    const mediumCount = Number(riskDistribution.MEDIUM || 0);
    const lowCount = Number(riskDistribution.LOW || 0);
    const total = highCount + mediumCount + lowCount;

    const toPct = (count) =>
      total > 0 ? `${((count / total) * 100).toFixed(1)}%` : '0.0%';

    return {
      total,
      items: [
        { name: 'High', value: highCount, pct: toPct(highCount), color: SEVERITY_COLORS.High },
        { name: 'Medium', value: mediumCount, pct: toPct(mediumCount), color: SEVERITY_COLORS.Medium },
        { name: 'Low', value: lowCount, pct: toPct(lowCount), color: SEVERITY_COLORS.Low },
      ],
    };
  }, [riskDistribution]);

  const donutChartData = useMemo(() => {
    if (severityBreakdown.total === 0) {
      return [{ name: 'None', value: 1, color: '#E5E7EB', isEmpty: true }];
    }
    return severityBreakdown.items.filter((item) => item.value > 0);
  }, [severityBreakdown]);

  const filteredEvents = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return recentAlerts;
    return recentAlerts.filter((alert) => {
      const source = String(
        alert.source_computer || alert.source_ip || alert.source_user || ''
      ).toLowerCase();
      const eventName = String(
        alert.title || alert.detection_category || ''
      ).toLowerCase();
      const severity = String(alert.risk_level || '').toLowerCase();
      const timeStr = formatEventTime(alert.created_at).toLowerCase();
      return (
        source.includes(query) ||
        eventName.includes(query) ||
        severity.includes(query) ||
        timeStr.includes(query)
      );
    });
  }, [recentAlerts, searchQuery]);

  const overviewUnavailable = !loadingOverview && !summary && Boolean(errorMessage);

  const metricCards = [
    {
      label: 'Logs Processed',
      value: overviewUnavailable
        ? '—'
        : Number(summary?.logs_processed || 0).toLocaleString(),
      sub: overviewUnavailable
        ? 'Backend unavailable'
        : `${Number(summary?.total_analysis_jobs || 0)} analysis job${
            Number(summary?.total_analysis_jobs || 0) === 1 ? '' : 's'
          }`,
      icon: FileText,
      tone: 'is-purple',
    },
    {
      label: 'Threats Detected',
      value: overviewUnavailable
        ? '—'
        : Number(summary?.threats_detected || 0).toLocaleString(),
      sub: overviewUnavailable
        ? 'Backend unavailable'
        : `${Number(summary?.pending_review_alerts || 0)} pending review`,
      icon: ShieldAlert,
      tone: 'is-rose',
    },
    {
      label: 'High Risk Alerts',
      value: overviewUnavailable
        ? '—'
        : Number(summary?.high_or_critical_alerts || 0).toLocaleString(),
      sub: overviewUnavailable ? 'Backend unavailable' : 'High & Critical severity',
      icon: Flame,
      tone: 'is-amber',
    },
    {
      label: 'Incidents (Open)',
      value: overviewUnavailable
        ? '—'
        : Number(summary?.open_incidents || 0).toLocaleString(),
      sub: overviewUnavailable
        ? 'Backend unavailable'
        : `${Number(summary?.total_incidents || 0)} total recorded`,
      icon: AlertTriangle,
      tone: 'is-emerald',
    },
  ];

  return (
    <div className="cbl-dashboard-overview">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Welcome Back, {analystName}</h1>
          <p className="cbl-dash-welcome-sub">
            Here&apos;s your security operations overview for today.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-2 rounded-3"
          onClick={() => {
            loadOverviewData();
            loadTimeline(timeRange);
          }}
          disabled={loadingOverview || loadingTimeline}
        >
          <RefreshCw size={14} />
          <span>Refresh</span>
        </button>
      </div>

      {errorMessage ? (
        <div
          className="alert alert-danger d-flex align-items-center justify-content-between gap-3 rounded-4 mb-4"
          role="alert"
        >
          <div className="d-flex align-items-center gap-2">
            <AlertCircle size={18} />
            <span>{errorMessage}</span>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-outline-danger"
            onClick={() => {
              loadOverviewData();
              loadTimeline(timeRange);
            }}
          >
            Retry
          </button>
        </div>
      ) : null}

      <div className="row g-3 mb-4">
        {metricCards.map((card) => {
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
        <div className="col-12 col-xl-7">
          <div className="cbl-dash-card h-100">
            <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
              <h2 className="cbl-dash-card-title">Security Activity Overview</h2>
              <select
                className="cbl-dash-range-select"
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value)}
                aria-label="Security activity time range"
              >
                {RANGE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            {loadingTimeline ? (
              <div className="cbl-dash-skeleton" style={{ height: '240px' }} />
            ) : (
              <>
                <div style={{ width: '100%', height: 235 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={timelineState.timeline}
                      margin={{ top: 10, right: 12, left: -16, bottom: 0 }}
                    >
                      <defs>
                        <linearGradient id="cblActivityFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#623BFF" stopOpacity={0.32} />
                          <stop offset="95%" stopColor="#405CFF" stopOpacity={0.03} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" vertical={false} />
                      <XAxis
                        dataKey="label"
                        tick={{ fontSize: 11, fill: '#6B6E8A' }}
                        axisLine={{ stroke: '#E3E2F6' }}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fontSize: 11, fill: '#6B6E8A' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip content={<ActivityTooltip />} />
                      <Area
                        type="monotone"
                        dataKey="events"
                        stroke="#623BFF"
                        strokeWidth={2.5}
                        fillOpacity={1}
                        fill="url(#cblActivityFill)"
                        activeDot={{ r: 5, fill: '#623BFF', stroke: '#FFFFFF', strokeWidth: 2 }}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
                {!timelineState.has_activity ? (
                  <p className="text-secondary small text-center mb-0 mt-2">
                    No log analysis activity recorded in this time window yet.
                  </p>
                ) : null}
              </>
            )}
          </div>
        </div>

        <div className="col-12 col-xl-5">
          <div className="cbl-dash-card h-100 d-flex flex-column justify-content-between">
            <div className="mb-3">
              <h2 className="cbl-dash-card-title">Threats by Severity</h2>
            </div>

            {loadingOverview ? (
              <div className="cbl-dash-skeleton" style={{ height: '210px' }} />
            ) : overviewUnavailable ? (
              <div className="text-center text-secondary small py-5 my-auto">
                Unable to load severity breakdown while the backend is unreachable.
              </div>
            ) : (
              <div className="d-flex flex-wrap align-items-center justify-content-center gap-4 my-auto">
                <div className="cbl-dash-donut-wrap">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={donutChartData}
                        dataKey="value"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={54}
                        outerRadius={76}
                        paddingAngle={severityBreakdown.total > 0 ? 3 : 0}
                        stroke="none"
                      >
                        {donutChartData.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="cbl-dash-donut-center">
                    <span className="cbl-dash-donut-total">
                      {severityBreakdown.total.toLocaleString()}
                    </span>
                    <span className="cbl-dash-donut-caption">Total Threats</span>
                  </div>
                </div>

                <div className="cbl-dash-legend-list">
                  {severityBreakdown.items.map((item) => (
                    <div key={item.name} className="cbl-dash-legend-row">
                      <div className="d-flex align-items-center gap-2">
                        <span
                          className="cbl-dash-legend-dot"
                          style={{ backgroundColor: item.color }}
                        />
                        <span className="fw-semibold text-dark">{item.name}</span>
                      </div>
                      <span className="text-secondary fw-semibold">
                        {item.value.toLocaleString()} ({item.pct})
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="row g-3">
        <div className="col-12 col-xl-7">
          <div className="cbl-dash-card h-100">
            <div className="d-flex align-items-center justify-content-between mb-3">
              <h2 className="cbl-dash-card-title">Recent Security Events</h2>
              {searchQuery ? (
                <span className="small text-secondary">
                  Filtered by &ldquo;{searchQuery}&rdquo;
                </span>
              ) : null}
            </div>

            {loadingOverview ? (
              <div className="cbl-dash-skeleton" style={{ height: '160px' }} />
            ) : overviewUnavailable ? (
              <div className="text-center py-4">
                <p className="text-secondary mb-0">
                  Unable to load recent security events while the backend is unreachable.
                </p>
              </div>
            ) : filteredEvents.length === 0 ? (
              <div className="text-center py-4">
                <p className="text-secondary mb-2">
                  {recentAlerts.length === 0
                    ? 'No security events detected yet. Upload or analyze security logs to populate live alerts.'
                    : 'No recent events match your search filter.'}
                </p>
                {recentAlerts.length === 0 ? (
                  <Link
                    to="/log-analysis"
                    className="btn btn-sm btn-outline-primary rounded-3"
                  >
                    Go to Log Analysis
                  </Link>
                ) : null}
              </div>
            ) : (
              <div className="table-responsive">
                <table className="cbl-dash-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source</th>
                      <th>Event</th>
                      <th>Severity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredEvents.slice(0, 6).map((alert) => {
                      const sourceValue =
                        alert.source_ip ||
                        alert.source_computer ||
                        alert.source_user ||
                        'Unknown Source';
                      const eventTitle =
                        alert.title || alert.detection_category || 'Security Alert';
                      return (
                        <tr key={alert.id || `${alert.created_at}-${eventTitle}`}>
                          <td className="text-nowrap">
                            {formatEventTime(alert.created_at)}
                          </td>
                          <td className="text-nowrap fw-medium">{sourceValue}</td>
                          <td>{eventTitle}</td>
                          <td>
                            <span
                              className={`cbl-dash-severity-pill ${getSeverityBadgeClass(
                                alert.risk_level
                              )}`}
                            >
                              {formatSeverityLabel(alert.risk_level)}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        <div className="col-12 col-xl-5">
          <div className="cbl-dash-card h-100 d-flex flex-column justify-content-between">
            <div className="mb-3">
              <h2 className="cbl-dash-card-title">Quick Actions</h2>
            </div>

            <div className="cbl-dash-quick-grid my-auto">
              <Link to="/log-analysis" className="cbl-dash-quick-btn">
                <span className="cbl-dash-quick-icon">
                  <UploadCloud size={19} />
                </span>
                <span>Upload Logs</span>
              </Link>

              <Link to="/threat-detection" className="cbl-dash-quick-btn">
                <span className="cbl-dash-quick-icon">
                  <Cpu size={19} />
                </span>
                <span>Analyze Logs</span>
              </Link>

              <Link to="/reports" className="cbl-dash-quick-btn">
                <span className="cbl-dash-quick-icon">
                  <FileBarChart size={19} />
                </span>
                <span>View Reports</span>
              </Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default DashboardPage;
