import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  FileBarChart,
  Info,
  Lightbulb,
  ShieldAlert,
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
import {
  downloadReportCsvApi,
  downloadReportPdfApi,
  fetchReportPreviewApi,
} from '../../services/api';

function formatDateTime(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso);
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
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

function ReportPreviewView({ reportId, onBack }) {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState('');
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  const loadPreview = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetchReportPreviewApi(reportId);
      setReport(res.report || null);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load report preview.'
      );
    } finally {
      setLoading(false);
    }
  }, [reportId]);

  useEffect(() => {
    loadPreview();
  }, [loadPreview]);

  const handleExport = async (format) => {
    if (!report || downloading) return;
    setDownloading(format);
    setError('');
    setSuccessMsg('');
    try {
      const ext = format.toLowerCase();
      const blob =
        format === 'PDF'
          ? await downloadReportPdfApi(report.id)
          : await downloadReportCsvApi(report.id);
      triggerBlobDownload(
        blob,
        `${report.external_report_id || 'security_report'}.${ext}`
      );
      setSuccessMsg(`${format} report downloaded successfully.`);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          `Unable to export ${format} report.`
      );
    } finally {
      setDownloading('');
    }
  };

  const content = report?.report_content || {};
  const metrics = content.key_metrics || [];
  const charts = content.charts || [];
  const detectedThreats = content.detected_threats_summary || [];
  const incidentsSummary = content.incidents_summary || [];
  const recommendationsSummary = content.recommendations_summary || [];
  const cols = content.findings_columns || [];
  const rows = content.findings_rows || [];
  const limitations = content.limitations || [];
  const isOverview = report?.report_type === 'SECURITY_OVERVIEW';

  return (
    <div className="cbl-report-preview">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div className="d-flex align-items-center gap-3">
          <button
            type="button"
            className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
            onClick={onBack}
          >
            <ArrowLeft size={15} />
            <span>Back to Reports</span>
          </button>
          <div>
            <h1 className="cbl-dash-welcome-title fs-4 mb-0">
              {report?.report_name || 'Report Preview'}
            </h1>
            <p className="cbl-dash-welcome-sub small">
              Cyber Black LogX • {report?.report_type_label || ''} • ID:{' '}
              {report?.external_report_id || reportId}
            </p>
          </div>
        </div>

        <div className="d-flex align-items-center gap-2">
          <button
            type="button"
            className="btn btn-sm btn-outline-primary d-inline-flex align-items-center gap-1 rounded-3"
            disabled={!report || Boolean(downloading)}
            onClick={() => handleExport('CSV')}
          >
            <Download size={14} />
            <span>{downloading === 'CSV' ? 'Exporting...' : 'Download CSV'}</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary d-inline-flex align-items-center gap-1 rounded-3 cbl-log-upload-btn"
            disabled={!report || Boolean(downloading)}
            onClick={() => handleExport('PDF')}
          >
            <Download size={14} />
            <span>{downloading === 'PDF' ? 'Exporting...' : 'Download PDF'}</span>
          </button>
        </div>
      </div>

      {successMsg ? (
        <div className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-4 small" role="status">
          <CheckCircle2 size={16} />
          <span>{successMsg}</span>
        </div>
      ) : null}

      {error ? (
        <div className="alert alert-danger d-flex align-items-center justify-content-between rounded-4 mb-4 small">
          <div className="d-flex align-items-center gap-2">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-outline-danger"
            onClick={loadPreview}
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading ? (
        <div className="cbl-dash-card">
          <div className="cbl-dash-skeleton" style={{ height: '240px' }} />
        </div>
      ) : report ? (
        <>
          <div className="cbl-dash-card mb-4">
            <div className="d-flex flex-wrap justify-content-between gap-2 small text-secondary mb-3 pb-2 border-bottom">
              <span>
                <strong>Reporting Period:</strong>{' '}
                {String(report.reporting_period_start || '').slice(0, 10)} to{' '}
                {String(report.reporting_period_end || '').slice(0, 10)}
              </span>
              <span>
                <strong>Generated At:</strong> {formatDateTime(report.created_at)}
              </span>
              <span>
                <strong>Generated By:</strong> {report.generated_by}
              </span>
            </div>

            <div className="d-flex align-items-center gap-2 mb-2">
              <FileBarChart size={18} className="text-primary" />
              <h2 className="cbl-dash-card-title">Executive Summary</h2>
            </div>
            <p className="mb-0 small">{content.executive_summary}</p>
          </div>

          {metrics.length > 0 ? (
            <div className="row g-3 mb-4">
              {metrics.map((m) => (
                <div key={m.label} className="col-6 col-md-4 col-xl-3">
                  <div className="cbl-dash-card h-100 py-3">
                    <div className="small text-secondary fw-semibold">{m.label}</div>
                    <div className="cbl-dash-metric-value fs-3 mt-1">
                      {typeof m.value === 'number'
                        ? m.value.toLocaleString()
                        : String(m.value ?? '—')}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : null}

          {charts.map((chart) => (
            <div key={chart.title} className="cbl-dash-card mb-4">
              <h2 className="cbl-dash-card-title mb-3">{chart.title}</h2>
              <div style={{ width: '100%', height: 210 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chart.data || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" vertical={false} />
                    <XAxis dataKey="name" tick={{ fontSize: 12, fill: '#11152E' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#623BFF" radius={[8, 8, 0, 0]} maxBarSize={56} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          ))}

          {(isOverview || detectedThreats.length > 0) ? (
            <div className="cbl-dash-card mb-4">
              <div className="d-flex align-items-center gap-2 mb-3">
                <ShieldAlert size={17} className="text-danger" />
                <h2 className="cbl-dash-card-title mb-0">Detected Threats</h2>
              </div>
              {detectedThreats.length > 0 ? (
                <div className="table-responsive">
                  <table className="cbl-dash-table">
                    <thead>
                      <tr>
                        <th>Detection ID</th>
                        <th>Source IP</th>
                        <th>Activity</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Score</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detectedThreats.map((t, idx) => (
                        <tr key={t.detection_id || idx}>
                          <td className="small text-secondary text-nowrap">{t.detection_id || '—'}</td>
                          <td className="small fw-semibold">{t.source_ip || '—'}</td>
                          <td className="small">{t.activity || '—'}</td>
                          <td className="small">{t.severity || 'LOW'}</td>
                          <td className="small">{t.status_label || '—'}</td>
                          <td className="small">{t.confidence_pct ?? 0}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-secondary small mb-0">
                  No detected threats recorded in the selected reporting period.
                </p>
              )}
            </div>
          ) : null}

          {(isOverview || incidentsSummary.length > 0) ? (
            <div className="cbl-dash-card mb-4">
              <div className="d-flex align-items-center gap-2 mb-3">
                <AlertTriangle size={17} className="text-warning" />
                <h2 className="cbl-dash-card-title mb-0">Incident Information</h2>
              </div>
              {incidentsSummary.length > 0 ? (
                <div className="table-responsive">
                  <table className="cbl-dash-table">
                    <thead>
                      <tr>
                        <th>Incident ID</th>
                        <th>Title</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Assigned Analyst</th>
                      </tr>
                    </thead>
                    <tbody>
                      {incidentsSummary.map((inc, idx) => (
                        <tr key={inc.incident_code || idx}>
                          <td className="small text-secondary text-nowrap">{inc.incident_code || '—'}</td>
                          <td className="small fw-semibold">{inc.title || '—'}</td>
                          <td className="small">{inc.severity || 'MEDIUM'}</td>
                          <td className="small">{inc.status_label || '—'}</td>
                          <td className="small">{inc.assigned_analyst || 'Unassigned'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-secondary small mb-0">
                  No security incidents recorded in the selected reporting period.
                </p>
              )}
            </div>
          ) : null}

          {(isOverview || recommendationsSummary.length > 0) ? (
            <div className="cbl-dash-card mb-4">
              <div className="d-flex align-items-center gap-2 mb-3">
                <Lightbulb size={17} className="text-primary" />
                <h2 className="cbl-dash-card-title mb-0">Recommendations</h2>
              </div>
              {recommendationsSummary.length > 0 ? (
                <div className="table-responsive">
                  <table className="cbl-dash-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Recommendation</th>
                        <th>Priority</th>
                        <th>Category</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {recommendationsSummary.map((rec, idx) => (
                        <tr key={rec.recommendation_id || idx}>
                          <td className="small text-secondary text-nowrap">{rec.recommendation_id || '—'}</td>
                          <td className="small fw-semibold">{rec.title || '—'}</td>
                          <td className="small">{rec.priority || 'LOW'}</td>
                          <td className="small">{rec.category || '—'}</td>
                          <td className="small">{rec.status_label || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-secondary small mb-0">
                  No recommendations generated in the selected reporting period.
                </p>
              )}
            </div>
          ) : null}

          <div className="cbl-dash-card mb-4">
            <h2 className="cbl-dash-card-title mb-3">Detailed Findings</h2>
            {cols.length > 0 && rows.length > 0 ? (
              <div className="table-responsive">
                <table className="cbl-dash-table">
                  <thead>
                    <tr>
                      {cols.map((col) => (
                        <th key={col}>{col}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.slice(0, 50).map((row, rIdx) => (
                      <tr key={rIdx}>
                        {row.map((cell, cIdx) => (
                          <td key={cIdx} className="small">
                            {cell !== null && cell !== undefined && cell !== ''
                              ? String(cell)
                              : '—'}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-secondary small mb-0">
                No detailed records found in the selected reporting period.
              </p>
            )}
          </div>

          {limitations.length > 0 ? (
            <div className="cbl-dash-card">
              <div className="d-flex align-items-center gap-2 mb-2">
                <Info size={16} className="text-primary" />
                <h2 className="cbl-dash-card-title">Report Limitations</h2>
              </div>
              <ul className="small text-secondary mb-0 ps-3">
                {limitations.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

export default ReportPreviewView;
