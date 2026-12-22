import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  FileBarChart,
  FileSpreadsheet,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import ReportPreviewView from '../components/reports/ReportPreviewView';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import {
  deleteReportApi,
  downloadReportCsvApi,
  downloadReportPdfApi,
  fetchReportsApi,
  fetchReportsSummaryApi,
  generateReportApi,
} from '../services/api';

const REPORT_TYPE_OPTIONS = [
  { value: 'SECURITY_OVERVIEW', label: 'Security Overview' },
  { value: 'THREAT_DETECTION', label: 'Threat Detection' },
  { value: 'LOG_ANALYSIS', label: 'Log Analysis' },
  { value: 'INCIDENT_MANAGEMENT', label: 'Incident Summary' },
  { value: 'RISK_ASSESSMENT', label: 'Risk Assessment' },
  { value: 'RECOMMENDATIONS', label: 'Recommendations' },
];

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

function triggerBlobDownload(blob, filename) {
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}

function ReportsPage() {
  const { settings } = useSettings();
  const { activeLogSetId, logSets, refreshLogSets } = useLogSet();
  const [previewReportId, setPreviewReportId] = useState(null);

  const [summary, setSummary] = useState(null);
  const [reports, setReports] = useState([]);
  const [totalReports, setTotalReports] = useState(0);
  const [lastUpdated, setLastUpdated] = useState('');

  const [loadingSummary, setLoadingSummary] = useState(true);
  const [loadingReports, setLoadingReports] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [downloadingId, setDownloadingId] = useState('');
  const [errorMessage, setErrorMessage] = useState('');
  const [statusMessage, setStatusMessage] = useState('');

  // Report generation form state
  const [reportType, setReportType] = useState('SECURITY_OVERVIEW');
  const [dateRange, setDateRange] = useState(
    () => settings?.application?.default_report_range || '7d'
  );
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [exportFormat, setExportFormat] = useState('PDF');
  const [scopeLogSetId, setScopeLogSetId] = useState(() => activeLogSetId || '');
  const [classificationFilter, setClassificationFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [detectionStatusFilter, setDetectionStatusFilter] = useState('ALL');
  const [incidentStatusFilter, setIncidentStatusFilter] = useState('ALL');
  const [formError, setFormError] = useState('');

  const dateFilteredLogSets = useMemo(() => {
    const items = logSets || [];
    if (!items.length) return [];
    const nowMs = Date.now();
    let startMs = null;
    let endMs = null;

    if (dateRange === '24h') {
      startMs = nowMs - 24 * 60 * 60 * 1000;
      endMs = nowMs;
    } else if (dateRange === '7d') {
      startMs = nowMs - 7 * 24 * 60 * 60 * 1000;
      endMs = nowMs;
    } else if (dateRange === '30d') {
      startMs = nowMs - 30 * 24 * 60 * 60 * 1000;
      endMs = nowMs;
    } else if (dateRange === 'custom') {
      if (startDate) {
        const s = new Date(`${startDate}T00:00:00`);
        if (!Number.isNaN(s.getTime())) startMs = s.getTime();
      }
      if (endDate) {
        const e = new Date(`${endDate}T23:59:59.999`);
        if (!Number.isNaN(e.getTime())) endMs = e.getTime();
      }
    }

    if (startMs === null && endMs === null) return items;
    return items.filter((ls) => {
      const rawTs = ls.created_at || ls.updated_at || ls.analysis_date;
      if (!rawTs) return true;
      const ts = new Date(rawTs).getTime();
      if (Number.isNaN(ts)) return true;
      if (startMs !== null && ts < startMs) return false;
      if (endMs !== null && ts > endMs) return false;
      return true;
    });
  }, [logSets, dateRange, startDate, endDate]);

  useEffect(() => {
    if (
      scopeLogSetId &&
      !dateFilteredLogSets.some((ls) => String(ls.id) === String(scopeLogSetId))
    ) {
      setScopeLogSetId('');
    }
  }, [dateFilteredLogSets, scopeLogSetId]);

  useEffect(() => {
    refreshLogSets();
  }, [refreshLogSets]);

  useEffect(() => {
    setScopeLogSetId(activeLogSetId || '');
  }, [activeLogSetId]);

  useEffect(() => {
    if (settings?.application?.default_report_range) {
      setDateRange(settings.application.default_report_range);
    }
  }, [settings?.application?.default_report_range]);

  const [typeFilter, setTypeFilter] = useState('ALL');
  const [page, setPage] = useState(0);
  const pageSize = Number(settings?.application?.table_page_size || 25);

  const loadSummary = useCallback(async () => {
    setLoadingSummary(true);
    try {
      const data = await fetchReportsSummaryApi(activeLogSetId || null);
      setSummary(data);
      setLastUpdated(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      );
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load reports summary.'
      );
    } finally {
      setLoadingSummary(false);
    }
  }, [activeLogSetId]);

  const loadReports = useCallback(async (signal) => {
    setLoadingReports(true);
    setErrorMessage('');
    try {
      const data = await fetchReportsApi(
        {
          report_type: typeFilter,
          limit: pageSize,
          offset: page * pageSize,
        },
        { signal }
      );
      setReports(data.reports || []);
      setTotalReports(Number(data.total || 0));
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load generated reports.'
      );
    } finally {
      setLoadingReports(false);
    }
  }, [typeFilter, page, pageSize]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  useEffect(() => {
    const controller = new AbortController();
    loadReports(controller.signal);
    return () => controller.abort();
  }, [loadReports]);

  const handleGenerate = async (e) => {
    e?.preventDefault();
    if (generating) return;
    setFormError('');

    if (dateRange === 'custom') {
      if (!startDate || !endDate) {
        setFormError('Please select both Start Date and End Date.');
        return;
      }
      if (startDate > endDate) {
        setFormError('Start Date cannot be later than End Date.');
        return;
      }
    }

    setGenerating(true);
    setStatusMessage('');
    setErrorMessage('');
    try {
      const res = await generateReportApi({
        report_type: reportType,
        date_range: dateRange,
        start_date: dateRange === 'custom' ? startDate : undefined,
        end_date: dateRange === 'custom' ? endDate : undefined,
        export_format: exportFormat,
        classification: classificationFilter,
        severity: severityFilter,
        detection_status: detectionStatusFilter,
        incident_status: incidentStatusFilter,
        ...(scopeLogSetId ? { log_set_id: scopeLogSetId } : {}),
      });
      await Promise.all([loadSummary(), loadReports()]);
      setStatusMessage('Security report generated successfully.');
    } catch (err) {
      setFormError(
        err?.response?.data?.detail ||
          err?.message ||
          'Failed to generate report.'
      );
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (rpt) => {
    if (downloadingId) return;
    setDownloadingId(rpt.id);
    setErrorMessage('');
    setStatusMessage('');
    try {
      const fmt = String(rpt.export_format || 'PDF').toUpperCase();
      const blob =
        fmt === 'CSV'
          ? await downloadReportCsvApi(rpt.id)
          : await downloadReportPdfApi(rpt.id);
      triggerBlobDownload(
        blob,
        `${rpt.external_report_id || 'security_report'}.${fmt.toLowerCase()}`
      );
      setStatusMessage(`${fmt} report ${rpt.external_report_id || ''} downloaded.`);
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to download report.'
      );
    } finally {
      setDownloadingId('');
    }
  };

  const handleDelete = async (rptId) => {
    setErrorMessage('');
    setStatusMessage('');
    try {
      await deleteReportApi(rptId);
      await Promise.all([loadSummary(), loadReports()]);
      setStatusMessage('Report deleted.');
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to delete report.'
      );
    }
  };

  if (previewReportId) {
    return (
      <ReportPreviewView
        reportId={previewReportId}
        onBack={() => {
          setPreviewReportId(null);
          loadSummary();
          loadReports();
        }}
      />
    );
  }

  const totalPages = Math.max(1, Math.ceil(totalReports / pageSize));

  const summaryCards = [
    {
      label: 'Reports Generated',
      value: Number(summary?.reports_generated || 0).toLocaleString(),
      sub: 'Saved SOC reports',
      icon: FileBarChart,
      tone: 'is-purple',
    },
    {
      label: 'Security Events Analyzed',
      value: Number(summary?.events_analyzed || 0).toLocaleString(),
      sub: 'Evaluated detection records',
      icon: ShieldAlert,
      tone: 'is-rose',
    },
    {
      label: 'Active Incidents',
      value: Number(summary?.active_incidents || 0).toLocaleString(),
      sub: 'Open & in-progress',
      icon: AlertTriangle,
      tone: 'is-amber',
    },
    {
      label: 'Pending Recommendations',
      value: Number(summary?.pending_recommendations || 0).toLocaleString(),
      sub: 'Awaiting analyst action',
      icon: Clock,
      tone: 'is-emerald',
    },
  ];

  return (
    <div className="cbl-reports-page">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Reports</h1>
          <p className="cbl-dash-welcome-sub">
            Generate, review, and export security reports from your log analysis, threat detection, risk assessment, recommendations, and incident management activities.
          </p>
          {lastUpdated ? (
            <div className="small text-secondary mt-1">
              Last updated at {lastUpdated}
            </div>
          ) : null}
        </div>
      </div>

      {statusMessage ? (
        <div
          className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-4 small"
          role="status"
        >
          <CheckCircle2 size={16} />
          <span>{statusMessage}</span>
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
              loadReports();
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
                {loadingSummary ? (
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
        <h2 className="cbl-dash-card-title mb-3">Generate Security Report</h2>
        {formError ? (
          <div className="alert alert-danger py-2 small mb-3">{formError}</div>
        ) : null}
        <form onSubmit={handleGenerate} className="row g-3 align-items-end">
          <div className="col-12 col-md-4 col-lg-3">
            <label htmlFor="rpt-type" className="form-label small fw-semibold">
              Report Type
            </label>
            <select
              id="rpt-type"
              className="form-select form-select-sm"
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
            >
              {REPORT_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="col-12 col-md-4 col-lg-3">
            <label htmlFor="rpt-range" className="form-label small fw-semibold">
              Date Range
            </label>
            <select
              id="rpt-range"
              className="form-select form-select-sm"
              value={dateRange}
              onChange={(e) => setDateRange(e.target.value)}
            >
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
              <option value="custom">Custom Range</option>
            </select>
          </div>

          {dateRange === 'custom' ? (
            <>
              <div className="col-6 col-lg-2">
                <label htmlFor="rpt-start" className="form-label small fw-semibold">
                  Start Date
                </label>
                <input
                  id="rpt-start"
                  type="date"
                  className="form-control form-control-sm"
                  value={startDate}
                  onChange={(e) => setStartDate(e.target.value)}
                  required
                />
              </div>
              <div className="col-6 col-lg-2">
                <label htmlFor="rpt-end" className="form-label small fw-semibold">
                  End Date
                </label>
                <input
                  id="rpt-end"
                  type="date"
                  className="form-control form-control-sm"
                  value={endDate}
                  onChange={(e) => setEndDate(e.target.value)}
                  required
                />
              </div>
            </>
          ) : null}

          <div className="col-6 col-md-2 col-lg-2">
            <label htmlFor="rpt-format" className="form-label small fw-semibold">
              Export Format
            </label>
            <select
              id="rpt-format"
              className="form-select form-select-sm"
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value)}
            >
              <option value="PDF">PDF</option>
            </select>
          </div>

          <div className="col-6 col-md-2 col-lg-auto">
            <button
              type="submit"
              className="btn btn-sm btn-primary cbl-log-upload-btn w-100"
              disabled={generating}
            >
              {generating ? 'Generating...' : 'Generate & Preview'}
            </button>
          </div>

          <div className="col-12 col-md-4 col-lg-3">
            <label htmlFor="rpt-logset" className="form-label small fw-semibold">
              Log Set Scope
            </label>
            <select
              id="rpt-logset"
              className="form-select form-select-sm"
              value={scopeLogSetId}
              onChange={(e) => setScopeLogSetId(e.target.value)}
            >
              <option value="">All Log Sets</option>
              {dateFilteredLogSets.map((ls) => (
                <option key={ls.id} value={ls.id}>
                  {ls.name}
                </option>
              ))}
            </select>
          </div>

          <div className="col-6 col-md-3 col-lg-2">
            <label htmlFor="rpt-cls" className="form-label small fw-semibold">
              Classification
            </label>
            <select
              id="rpt-cls"
              className="form-select form-select-sm"
              value={classificationFilter}
              onChange={(e) => setClassificationFilter(e.target.value)}
            >
              <option value="ALL">All Events</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="NORMAL">Normal / Baseline</option>
            </select>
          </div>

          <div className="col-6 col-md-3 col-lg-2">
            <label htmlFor="rpt-sev" className="form-label small fw-semibold">
              Severity
            </label>
            <select
              id="rpt-sev"
              className="form-select form-select-sm"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
        </form>
      </div>

      <div className="cbl-dash-card">
        <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
          <h2 className="cbl-dash-card-title">Recent Reports</h2>
        </div>

        {loadingReports ? (
          <div className="cbl-dash-skeleton" style={{ height: '190px' }} />
        ) : reports.length === 0 ? (
          <div className="text-center py-4 text-secondary">
            <p className="fw-medium mb-1">
              {typeFilter !== 'ALL'
                ? 'No reports match the selected report type.'
                : 'No reports generated yet.'}
            </p>
            <p className="small mb-0">
              {typeFilter !== 'ALL'
                ? 'Switch the filter back to All Types or generate a new report for this category.'
                : 'Select a report type and date range above to generate your first SOC report.'}
            </p>
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="cbl-dash-table">
                <thead>
                  <tr>
                    <th>Report ID</th>
                    <th>Report Name</th>
                    <th>Type</th>
                    <th>Date Range</th>
                    <th>Format</th>
                    <th>Status</th>
                    <th>Generated</th>
                    <th>Generated By</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {reports.map((rpt) => (
                    <tr key={rpt.id}>
                      <td className="small text-secondary text-nowrap">
                        {rpt.external_report_id}
                      </td>
                      <td className="fw-semibold">{rpt.report_name}</td>
                      <td className="small">{rpt.report_type_label}</td>
                      <td className="small text-nowrap">
                        {String(rpt.reporting_period_start || '').slice(0, 10)} →{' '}
                        {String(rpt.reporting_period_end || '').slice(0, 10)}
                      </td>
                      <td>
                        <span className="badge rounded-pill text-bg-light border text-dark">
                          {rpt.export_format}
                        </span>
                      </td>
                      <td>
                        <span className="badge rounded-pill text-bg-success bg-opacity-10 text-success border border-success border-opacity-25">
                          {rpt.report_status === 'GENERATED' ? 'Completed' : rpt.report_status || 'Completed'}
                        </span>
                      </td>
                      <td className="small text-nowrap">
                        {formatDateTime(rpt.created_at)}
                      </td>
                      <td className="small">{rpt.generated_by}</td>
                      <td>
                        <div className="d-flex align-items-center gap-2">
                          <button
                            type="button"
                            className="btn btn-sm btn-link p-0 text-decoration-none d-inline-flex align-items-center gap-1"
                            onClick={() => setPreviewReportId(rpt.id)}
                          >
                            <Eye size={14} />
                            <span>Open</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-link p-0 text-decoration-none d-inline-flex align-items-center gap-1"
                            onClick={() => handleDownload(rpt)}
                            disabled={downloadingId === rpt.id}
                          >
                            <Download size={14} />
                            <span>
                              {downloadingId === rpt.id ? '...' : 'Download'}
                            </span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-link p-0 text-danger text-decoration-none"
                            onClick={() => handleDelete(rpt.id)}
                            aria-label={`Delete ${rpt.report_name}`}
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="d-flex align-items-center justify-content-between mt-3 pt-2 border-top">
              <span className="small text-secondary">
                Showing {reports.length} of {totalReports} report(s)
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
  );
}

export default ReportsPage;
