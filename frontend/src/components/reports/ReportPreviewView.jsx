import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  Eye,
  FileBarChart,
  Globe,
  Info,
  Lightbulb,
  ShieldAlert,
  ShieldCheck,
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
import {
  downloadReportCsvApi,
  downloadReportPdfApi,
  fetchReportPreviewApi,
} from '../../services/api';

const SEVERITY_COLORS = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#d97706',
  low: '#16a34a',
};

function getMetricAccent(label) {
  const k = String(label || '').toLowerCase();
  if (k.includes('suspicious') || k.includes('malicious')) {
    return { border: '#dc2626', color: '#dc2626', bg: '#fef2f2' };
  }
  if (k.includes('open') || k.includes('active')) {
    return { border: '#ea580c', color: '#ea580c', bg: '#fff7ed' };
  }
  if (k.includes('pending')) {
    return { border: '#d97706', color: '#b45309', bg: '#fffbeb' };
  }
  if (k.includes('normal') || k.includes('baseline') || k.includes('resolved')) {
    return { border: '#16a34a', color: '#15803d', bg: '#f0fdf4' };
  }
  if (k.includes('detected')) {
    return { border: '#4f46e5', color: '#4338ca', bg: '#eef2ff' };
  }
  return { border: '#2563eb', color: '#1d4ed8', bg: '#eff6ff' };
}

function getSeverityBadgeStyle(sev) {
  const s = String(sev || '').toUpperCase();
  if (s === 'CRITICAL') return { background: '#fee2e2', color: '#b91c1c' };
  if (s === 'HIGH') return { background: '#ffedd5', color: '#c2410c' };
  if (s === 'MEDIUM') return { background: '#fef3c7', color: '#b45309' };
  return { background: '#dcfce7', color: '#15803d' };
}

function getStatusBadgeStyle(status) {
  const s = String(status || '').toLowerCase();
  if (s.includes('malicious') || s.includes('suspicious')) {
    return { background: '#fee2e2', color: '#b91c1c' };
  }
  if (s.includes('completed') || s.includes('normal') || s.includes('resolved') || s.includes('low risk')) {
    return { background: '#dcfce7', color: '#15803d' };
  }
  if (s.includes('internal') || s.includes('skipped')) {
    return { background: '#e0f2fe', color: '#0369a1' };
  }
  if (s.includes('pending') || s.includes('progress')) {
    return { background: '#fef3c7', color: '#b45309' };
  }
  return { background: '#f1f5f9', color: '#475569' };
}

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
  const [previewing, setPreviewing] = useState(false);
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

  const handlePreviewPdf = async () => {
    if (!report || previewing) return;
    setPreviewing(true);
    setError('');
    setSuccessMsg('');
    try {
      const rawBlob = await downloadReportPdfApi(report.id);
      const pdfBlob =
        rawBlob instanceof Blob && rawBlob.type === 'application/pdf'
          ? rawBlob
          : new Blob([rawBlob], { type: 'application/pdf' });
      const url = window.URL.createObjectURL(pdfBlob);
      window.open(url, '_blank', 'noopener,noreferrer');
      setTimeout(() => window.URL.revokeObjectURL(url), 60000);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to preview PDF report.'
      );
    } finally {
      setPreviewing(false);
    }
  };

  const content = report?.report_content || {};
  const metrics = content.key_metrics || [];
  const charts = content.charts || [];
  const detectedThreats = content.detected_threats_summary || [];
  const tiSummary = content.threat_intelligence_summary || [];
  const riskSummary = content.risk_assessment_summary || null;
  const incidentsSummary = content.incidents_summary || [];
  const recommendationsSummary = content.recommendations_summary || [];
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
            className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1 rounded-3"
            disabled={!report || previewing || Boolean(downloading)}
            onClick={handlePreviewPdf}
          >
            <Eye size={14} />
            <span>{previewing ? 'Opening...' : 'Preview PDF'}</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary d-inline-flex align-items-center gap-1 rounded-3 cbl-log-upload-btn"
            disabled={!report || previewing || Boolean(downloading)}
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
          {/* 1. Overview Cards */}
          {metrics.length > 0 ? (
            <div className="row g-3 mb-4">
              {metrics.map((m) => {
                const accent = getMetricAccent(m.label);
                return (
                  <div key={m.label} className="col-6 col-md-4 col-xl-3">
                    <div
                      className="cbl-dash-card h-100 py-3"
                      style={{
                        borderTop: `4px solid ${accent.border}`,
                        background: accent.bg,
                      }}
                    >
                      <div className="small text-secondary fw-semibold">{m.label}</div>
                      <div
                        className="cbl-dash-metric-value fs-3 mt-1"
                        style={{ color: accent.color }}
                      >
                        {typeof m.value === 'number'
                          ? m.value.toLocaleString()
                          : String(m.value ?? '—')}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}

          {/* 2. Summary Paragraph */}
          <div
            className="cbl-dash-card mb-4"
            style={{ borderLeft: '4px solid #2563eb' }}
          >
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
              <h2 className="cbl-dash-card-title mb-0">Executive Summary</h2>
            </div>
            <p className="mb-0 small text-dark">{content.executive_summary}</p>
          </div>

          {/* 3a. Threat Detection Module */}
          {(isOverview || detectedThreats.length > 0) ? (
            <div className="cbl-dash-card mb-4" style={{ borderTop: '3px solid #dc2626' }}>
              <div className="d-flex align-items-center justify-content-between gap-2 mb-3">
                <div className="d-flex align-items-center gap-2">
                  <ShieldAlert size={18} style={{ color: '#dc2626' }} />
                  <h2 className="cbl-dash-card-title mb-0">1. Threat Detection</h2>
                </div>
                <span className="badge rounded-pill" style={{ background: '#fee2e2', color: '#b91c1c' }}>
                  {detectedThreats.length} event(s)
                </span>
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
                          <td className="small fw-semibold text-nowrap">{t.source_ip || '—'}</td>
                          <td className="small">{t.activity || '—'}</td>
                          <td>
                            <span className="badge rounded-pill" style={getSeverityBadgeStyle(t.severity)}>
                              {t.severity || 'LOW'}
                            </span>
                          </td>
                          <td>
                            <span className="badge rounded-pill" style={getStatusBadgeStyle(t.status_label)}>
                              {t.status_label || '—'}
                            </span>
                          </td>
                          <td className="small fw-semibold">{t.confidence_pct ?? 0}%</td>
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

          {/* 3b. Threat Intelligence Module */}
          {(isOverview || tiSummary.length > 0) ? (
            <div className="cbl-dash-card mb-4" style={{ borderTop: '3px solid #0284c7' }}>
              <div className="d-flex align-items-center justify-content-between gap-2 mb-3">
                <div className="d-flex align-items-center gap-2">
                  <Globe size={18} style={{ color: '#0284c7' }} />
                  <h2 className="cbl-dash-card-title mb-0">2. Threat Intelligence</h2>
                </div>
                <span className="badge rounded-pill" style={{ background: '#e0f2fe', color: '#0369a1' }}>
                  {tiSummary.length} IP(s)
                </span>
              </div>
              {tiSummary.length > 0 ? (
                <div className="table-responsive">
                  <table className="cbl-dash-table">
                    <thead>
                      <tr>
                        <th>IP Address</th>
                        <th>IP Category</th>
                        <th>VirusTotal</th>
                        <th>AbuseIPDB</th>
                        <th>Verdict</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {tiSummary.map((ti, idx) => (
                        <tr key={ti.ip_address || idx}>
                          <td className="small fw-semibold text-nowrap">{ti.ip_address}</td>
                          <td className="small text-nowrap">{ti.ip_category}</td>
                          <td className="small text-nowrap">{ti.virustotal}</td>
                          <td className="small text-nowrap">{ti.abuseipdb}</td>
                          <td>
                            <span className="badge rounded-pill" style={getStatusBadgeStyle(ti.verdict)}>
                              {ti.verdict}
                            </span>
                          </td>
                          <td>
                            <span className="badge rounded-pill" style={getStatusBadgeStyle(ti.lookup_status)}>
                              {ti.lookup_status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-secondary small mb-0">
                  No Threat Intelligence lookups recorded in the selected reporting period.
                </p>
              )}
            </div>
          ) : null}

          {/* 3c. Risk Assessment Module */}
          <div className="cbl-dash-card mb-4" style={{ borderTop: '3px solid #ea580c' }}>
            <div className="d-flex align-items-center justify-content-between gap-2 mb-3">
              <div className="d-flex align-items-center gap-2">
                <AlertTriangle size={18} style={{ color: '#ea580c' }} />
                <h2 className="cbl-dash-card-title mb-0">3. Risk Assessment</h2>
              </div>
              {riskSummary ? (
                <span className="badge rounded-pill" style={getSeverityBadgeStyle(riskSummary.highest_risk_level)}>
                  Highest Risk: {riskSummary.highest_risk_level}
                </span>
              ) : null}
            </div>

            {riskSummary ? (
              <div className="row g-2 mb-3 small">
                {[
                  ['Critical', riskSummary.critical_count, '#dc2626', '#fef2f2'],
                  ['High', riskSummary.high_count, '#ea580c', '#fff7ed'],
                  ['Medium', riskSummary.medium_count, '#d97706', '#fffbeb'],
                  ['Low', riskSummary.low_count, '#16a34a', '#f0fdf4'],
                ].map(([label, val, col, bg]) => (
                  <div key={label} className="col-6 col-md-3">
                    <div className="rounded-3 p-2 px-3 border" style={{ background: bg, borderColor: col }}>
                      <div className="text-secondary fw-semibold">{label}</div>
                      <div className="h5 fw-bold mb-0" style={{ color: col }}>
                        {Number(val || 0).toLocaleString()}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            ) : null}

            {charts.map((chart) => (
              <div key={chart.title} style={{ width: '100%', height: 220 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chart.data || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#ECEAF8" vertical={false} />
                    <XAxis dataKey="name" tick={{ fontSize: 12, fill: '#11152E' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#6B6E8A' }} />
                    <Tooltip />
                    <Bar dataKey="count" radius={[8, 8, 0, 0]} maxBarSize={56}>
                      {(chart.data || []).map((entry, idx) => (
                        <Cell
                          key={`cell-${idx}`}
                          fill={
                            SEVERITY_COLORS[String(entry.name || '').toLowerCase()] || '#2563eb'
                          }
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ))}
          </div>

          {/* 3d. Recommendations Module */}
          {(isOverview || recommendationsSummary.length > 0) ? (
            <div className="cbl-dash-card mb-4" style={{ borderTop: '3px solid #16a34a' }}>
              <div className="d-flex align-items-center justify-content-between gap-2 mb-3">
                <div className="d-flex align-items-center gap-2">
                  <Lightbulb size={18} style={{ color: '#16a34a' }} />
                  <h2 className="cbl-dash-card-title mb-0">4. Recommendations</h2>
                </div>
                <span className="badge rounded-pill" style={{ background: '#dcfce7', color: '#15803d' }}>
                  {recommendationsSummary.length} item(s)
                </span>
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
                          <td>
                            <span className="badge rounded-pill" style={getSeverityBadgeStyle(rec.priority)}>
                              {rec.priority || 'LOW'}
                            </span>
                          </td>
                          <td className="small">{rec.category || '—'}</td>
                          <td>
                            <span className="badge rounded-pill" style={getStatusBadgeStyle(rec.status_label)}>
                              {rec.status_label || '—'}
                            </span>
                          </td>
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

          {/* Incident Information (if present) */}
          {incidentsSummary.length > 0 ? (
            <div className="cbl-dash-card mb-4" style={{ borderTop: '3px solid #6366f1' }}>
              <div className="d-flex align-items-center gap-2 mb-3">
                <AlertTriangle size={17} style={{ color: '#6366f1' }} />
                <h2 className="cbl-dash-card-title mb-0">Incident Information</h2>
              </div>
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
                        <td>
                          <span className="badge rounded-pill" style={getSeverityBadgeStyle(inc.severity)}>
                            {inc.severity || 'MEDIUM'}
                          </span>
                        </td>
                        <td>
                          <span className="badge rounded-pill" style={getStatusBadgeStyle(inc.status_label)}>
                            {inc.status_label || '—'}
                          </span>
                        </td>
                        <td className="small">{inc.assigned_analyst || 'Unassigned'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}

          {/* 4. Conclusion */}
          <div
            className="cbl-dash-card mb-4"
            style={{
              background: 'linear-gradient(135deg, #eff6ff 0%, #f0fdf4 100%)',
              borderLeft: '4px solid #16a34a',
            }}
          >
            <div className="d-flex align-items-center gap-2 mb-2">
              <ShieldCheck size={18} style={{ color: '#15803d' }} />
              <h2 className="cbl-dash-card-title mb-0" style={{ color: '#14532d' }}>
                Conclusion
              </h2>
            </div>
            <p className="mb-0 small text-dark">
              {content.conclusion || content.executive_summary}
            </p>
          </div>

          {limitations.length > 0 ? (
            <div className="cbl-dash-card">
              <div className="d-flex align-items-center gap-2 mb-2">
                <Info size={16} className="text-primary" />
                <h2 className="cbl-dash-card-title mb-0">Report Limitations</h2>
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
