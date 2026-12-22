import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Lightbulb,
  ShieldAlert,
} from 'lucide-react';
import { fetchRecommendationDetailsApi } from '../../services/api';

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

function RecommendationDetailsView({ recommendationId, onBack }) {
  const [rec, setRec] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetchRecommendationDetailsApi(recommendationId);
      const item = res.recommendation || null;
      setRec(item);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load recommendation details.'
      );
    } finally {
      setLoading(false);
    }
  }, [recommendationId]);

  useEffect(() => {
    loadDetails();
  }, [loadDetails]);

  return (
    <div className="cbl-rec-details">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div className="d-flex align-items-center gap-3">
          <button
            type="button"
            className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
            onClick={onBack}
          >
            <ArrowLeft size={15} />
            <span>Back to Recommendations</span>
          </button>
          <div>
            <h1 className="cbl-dash-welcome-title fs-4 mb-0">
              {rec?.title || 'Recommendation Details'}
            </h1>
            <p className="cbl-dash-welcome-sub small">
              ID: {rec?.recommendation_id || recommendationId}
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
      ) : null}

      {loading ? (
        <div className="cbl-dash-card">
          <div className="cbl-dash-skeleton" style={{ height: '240px' }} />
        </div>
      ) : rec ? (
        <>
          <div className="row g-3 mb-4">
            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Priority</div>
                <div className="mt-2">
                  <span
                    className={`cbl-dash-severity-pill ${getPriorityBadgeClass(
                      rec.priority
                    )}`}
                  >
                    {rec.priority_label}
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Status</div>
                <div className="mt-2">
                  <span
                    className={`cbl-log-status-pill ${getStatusBadgeClass(
                      rec.status
                    )}`}
                  >
                    {rec.status_label}
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Category</div>
                <div className="fw-bold mt-2">{rec.category}</div>
              </div>
            </div>

            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Created Date</div>
                <div className="small fw-semibold mt-2">
                  {formatDateTime(rec.created_at)}
                </div>
              </div>
            </div>
          </div>

          <div className="row g-3 mb-4">
            <div className="col-12 col-lg-7">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-2">
                  <Lightbulb size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">
                    Why This Recommendation Was Generated
                  </h2>
                </div>
                <p className="small mb-3">{rec.description}</p>

                <h3 className="small fw-bold text-secondary text-uppercase mb-2">
                  Supporting Evidence
                </h3>
                {Array.isArray(rec.supporting_evidence) &&
                rec.supporting_evidence.length > 0 ? (
                  <ul className="list-unstyled d-flex flex-column gap-2 small mb-3">
                    {rec.supporting_evidence.map((ev, idx) => (
                      <li
                        key={`${ev.feature || 'ev'}-${idx}`}
                        className="p-2 rounded-3 bg-light border"
                      >
                        <div className="fw-semibold">
                          {ev.feature || 'Indicator'}:{' '}
                          <span className="text-primary">
                            {String(ev.observed_value ?? '—')}
                          </span>
                        </div>
                        <div className="text-secondary">{ev.description}</div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-secondary small mb-3">
                    No elevated behavioral indicators attached; recommendation reflects baseline rule guidance.
                  </p>
                )}

                {Array.isArray(rec.limitations) && rec.limitations.length > 0 ? (
                  <div className="p-2 rounded-3 bg-light border small text-secondary">
                    <strong>Engine Note:</strong> {rec.limitations[0]}
                  </div>
                ) : null}
              </div>
            </div>

            <div className="col-12 col-lg-5">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <ShieldAlert size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">Security Context</h2>
                </div>
                <div className="row g-3 small">
                  {[
                    ['Related Event', rec.related_event],
                    ['Alert ID', rec.external_alert_id || rec.alert_id || '—'],
                    ['Source IP / Host', rec.source_ip || '—'],
                    ['Source Log File', rec.source_log_file || 'Direct API Batch'],
                    [
                      'Primary Model',
                      rec.model_findings?.model_name || 'PU-Bagging Random Forest',
                    ],
                    [
                      'Suspicion Score',
                      rec.model_findings?.suspicion_score !== undefined
                        ? `${Math.round(
                            Number(rec.model_findings.suspicion_score) * 100
                          )} / 100`
                        : '—',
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
          </div>
        </>
      ) : null}
    </div>
  );
}

export default RecommendationDetailsView;
