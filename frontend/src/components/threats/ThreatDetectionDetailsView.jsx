import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ArrowLeft, Cpu, FileText, Globe, ShieldAlert } from 'lucide-react';
import { fetchThreatDetectionResultDetailsApi } from '../../services/api';

function formatTimestamp(ts) {
  if (!ts) return '—';
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return String(ts);
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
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

function ThreatDetectionDetailsView({ detectionId, onBack }) {
  const [detection, setDetection] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetchThreatDetectionResultDetailsApi(detectionId);
      setDetection(res.detection || null);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load detection details.'
      );
    } finally {
      setLoading(false);
    }
  }, [detectionId]);

  useEffect(() => {
    loadDetails();
  }, [loadDetails]);

  return (
    <div className="cbl-td-details">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div className="d-flex align-items-center gap-3">
          <button
            type="button"
            className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
            onClick={onBack}
          >
            <ArrowLeft size={15} />
            <span>Back to Threat Detection</span>
          </button>
          <div>
            <h1 className="cbl-dash-welcome-title fs-4 mb-0">
              {detection?.activity || 'Detection Details'}
            </h1>
            <p className="cbl-dash-welcome-sub small">
              Detection ID: {detection?.detection_id || detectionId}
            </p>
          </div>
        </div>
      </div>

      {error ? (
        <div className="alert alert-danger d-flex align-items-center justify-content-between rounded-4 mb-4">
          <div className="d-flex align-items-center gap-2">
            <AlertCircle size={17} />
            <span>{error}</span>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-outline-danger"
            onClick={loadDetails}
          >
            Retry
          </button>
        </div>
      ) : loading ? (
        <div className="cbl-dash-card">
          <div className="cbl-dash-skeleton" style={{ height: '240px' }} />
        </div>
      ) : detection ? (
        <>
          <div className="row g-3 mb-4">
            <div className="col-6 col-md-4 col-xl-2">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Status</div>
                <div className="mt-2">
                  <span
                    className={`cbl-td-status-pill ${
                      detection.status_label === 'Suspicious'
                        ? 'is-suspicious'
                        : 'is-normal'
                    }`}
                  >
                    {detection.status_label}
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-4 col-xl-2">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Severity</div>
                <div className="mt-2">
                  <span
                    className={`cbl-dash-severity-pill ${getSeverityBadgeClass(
                      detection.severity
                    )}`}
                  >
                    {detection.severity}
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-4 col-xl-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">
                  RF Suspicion Score
                </div>
                <div className="fw-bold fs-5 mt-1">
                  {detection.confidence_pct}% ({detection.suspicion_score})
                </div>
              </div>
            </div>

            <div className="col-6 col-md-6 col-xl-2">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">
                  Analyst Review
                </div>
                <div className="small fw-bold mt-2">
                  {String(detection.analyst_status || 'PENDING_REVIEW').replace(
                    /_/g,
                    ' '
                  )}
                </div>
              </div>
            </div>

            <div className="col-12 col-md-6 col-xl-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">
                  Source Log File
                </div>
                <div className="small fw-bold mt-2 text-truncate">
                  {detection.source_log_file || 'Direct API Batch'}
                </div>
              </div>
            </div>
          </div>

          <div className="row g-3 mb-4">
            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <ShieldAlert size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">Event &amp; Network Context</h2>
                </div>
                <div className="row g-3 small">
                  {[
                    ['Event Timestamp', formatTimestamp(detection.timestamp)],
                    ['Source IP / Host', detection.source_ip || '—'],
                    ['Destination IP', detection.destination_ip || '—'],
                    ['Protocol', detection.protocol || '—'],
                    ['Username / Account', detection.username || '—'],
                    ['Detection Method', detection.detection_method],
                    ['Isolation Forest Score', detection.anomaly_score],
                    [
                      'Frequency Baseline',
                      detection.frequency_baseline_score ?? '—',
                    ],
                  ].map(([label, val]) => (
                    <div key={label} className="col-6">
                      <div className="text-secondary fw-semibold">{label}</div>
                      <div className="fw-medium text-break">{val}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <Cpu size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">
                    Extracted Feature Evidence
                  </h2>
                </div>
                {Array.isArray(detection.evidence) &&
                detection.evidence.length > 0 ? (
                  <ul className="list-unstyled mb-0 d-flex flex-column gap-2 small">
                    {detection.evidence.map((ev, idx) => (
                      <li
                        key={`${ev.feature || 'ev'}-${idx}`}
                        className="p-2 rounded-3 bg-light border"
                      >
                        <div className="fw-semibold">
                          {ev.feature}:{' '}
                          <span className="text-primary">
                            {String(ev.observed_value ?? '—')}
                          </span>
                        </div>
                        <div className="text-secondary">{ev.description}</div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-secondary small mb-0">
                    No anomalous rule or threshold features triggered for this event.
                  </p>
                )}
              </div>
            </div>
          </div>

          <div className="cbl-dash-card mb-4">
            <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
              <div className="d-flex align-items-center gap-2">
                <Globe size={18} className="text-primary" />
                <h2 className="cbl-dash-card-title mb-0">
                  External Threat Intelligence
                </h2>
              </div>
              <Link
                to={(() => {
                  const params = new URLSearchParams();
                  const lsId =
                    detection.original_record?.log_set_id ||
                    detection.threat_intelligence?.log_set_id ||
                    '';
                  const ipVal =
                    detection.threat_intelligence?.ip_address ||
                    (detection.source_ip && detection.source_ip !== '—'
                      ? detection.source_ip
                      : '');
                  if (lsId) params.set('logSetId', lsId);
                  if (detection.source_log_file) {
                    params.set('logSetName', detection.source_log_file);
                  }
                  if (ipVal) params.set('ip', ipVal);
                  const qs = params.toString();
                  return qs ? `/threat-intelligence?${qs}` : '/threat-intelligence';
                })()}
                className="btn btn-outline-primary btn-sm"
              >
                Open Threat Intelligence
              </Link>
            </div>
            {detection.threat_intelligence ? (
              <div className="small">
                <div className="d-flex flex-wrap align-items-center gap-2 mb-2">
                  <span className="fw-semibold">
                    IP: {detection.threat_intelligence.ip_address}
                  </span>
                  <span className="badge bg-primary">
                    {detection.threat_intelligence.combined_assessment?.verdict || 'INSUFFICIENT DATA'}
                  </span>
                  <span className="text-secondary">
                    Last lookup: {formatTimestamp(detection.threat_intelligence.queried_at)}
                  </span>
                </div>
                <ul className="mb-0 ps-3 text-secondary">
                  {(detection.threat_intelligence.combined_assessment?.evidence || []).map((ev, idx) => (
                    <li key={idx}>{ev}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <p className="text-secondary small mb-0">
                No external Threat Intelligence lookup recorded for this IP yet.
              </p>
            )}
          </div>

          <div className="cbl-dash-card">
            <div className="d-flex align-items-center gap-2 mb-3">
              <FileText size={18} className="text-primary" />
              <h2 className="cbl-dash-card-title">Original Parsed Log Record</h2>
            </div>
            {detection.original_record ? (
              <>
                <div className="row g-3 small mb-0">
                  {[
                    ['Record ID', detection.original_record.record_id],
                    ['Row Number', detection.original_record.row_number],
                    ['Event Timestamp', detection.original_record.event_timestamp || detection.timestamp || '—'],
                    ['Source IP', detection.original_record.source_ip || detection.source_ip || '—'],
                    ['Destination IP', detection.original_record.destination_ip || detection.destination_ip || '—'],
                    ['Protocol', detection.original_record.protocol || '—'],
                    ['Source Port', detection.original_record.source_port ?? '—'],
                    ['Destination Port', detection.original_record.destination_port ?? '—'],
                    ['Event Type', detection.original_record.event_type || '—'],
                    ['Action', detection.original_record.action || '—'],
                    ['Status', detection.original_record.status || '—'],
                    ['Message', detection.original_record.message || '—'],
                  ].map(([label, val]) => (
                    <div key={label} className="col-6 col-md-4">
                      <div className="text-secondary fw-semibold">{label}</div>
                      <div className="fw-medium text-break">{val}</div>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <p className="text-secondary small mb-0">
                Original parsed log row is not linked to this record.
              </p>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}

export default ThreatDetectionDetailsView;
