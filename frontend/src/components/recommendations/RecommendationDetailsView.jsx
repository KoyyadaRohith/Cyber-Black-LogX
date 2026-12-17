import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  ClipboardCheck,
  Lightbulb,
  ShieldAlert,
} from 'lucide-react';
import {
  fetchRecommendationDetailsApi,
  updateRecommendationStatusApi,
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
  const [notes, setNotes] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [saveMessage, setSaveMessage] = useState('');

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetchRecommendationDetailsApi(recommendationId);
      const item = res.recommendation || null;
      setRec(item);
      setNotes(item?.analyst_notes || '');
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

  const handleStatusUpdate = async (newStatus) => {
    if (!rec || saving) return;
    setSaving(true);
    setError('');
    setSaveMessage('');
    try {
      const res = await updateRecommendationStatusApi(rec.id, newStatus, notes);
      setRec(res.recommendation);
      setNotes(res.recommendation?.analyst_notes || '');
      setSaveMessage(`Status updated to ${res.recommendation?.status_label}.`);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to update recommendation status.'
      );
    } finally {
      setSaving(false);
    }
  };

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

      {saveMessage ? (
        <div className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-4 small">
          <CheckCircle2 size={16} />
          <span>{saveMessage}</span>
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

          <div className="row g-3 mb-4">
            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <ClipboardCheck size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">Recommended Actions</h2>
                </div>
                {Array.isArray(rec.recommended_actions) &&
                rec.recommended_actions.length > 0 ? (
                  <ol className="small ps-3 mb-3 d-flex flex-column gap-2">
                    {rec.recommended_actions.map((act, i) => (
                      <li key={i}>{act}</li>
                    ))}
                  </ol>
                ) : (
                  <p className="text-secondary small mb-3">No actions listed.</p>
                )}

                {Array.isArray(rec.investigation_steps) &&
                rec.investigation_steps.length > 0 ? (
                  <>
                    <h3 className="small fw-bold text-secondary text-uppercase mb-2">
                      Investigation Steps
                    </h3>
                    <ol className="small ps-3 mb-0 d-flex flex-column gap-1 text-secondary">
                      {rec.investigation_steps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ol>
                  </>
                ) : null}
              </div>
            </div>

            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <h2 className="cbl-dash-card-title mb-3">Analyst Actions</h2>
                <div className="mb-3">
                  <label
                    htmlFor="rec-analyst-notes"
                    className="form-label small fw-semibold text-secondary"
                  >
                    Analyst Notes
                  </label>
                  <textarea
                    id="rec-analyst-notes"
                    className="form-control form-control-sm"
                    rows={3}
                    placeholder="Record triage notes or mitigation outcome..."
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                </div>

                <div className="d-flex flex-wrap gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-primary"
                    disabled={saving}
                    onClick={() => handleStatusUpdate('IN_PROGRESS')}
                  >
                    Mark as In Progress
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-success"
                    disabled={saving}
                    onClick={() => handleStatusUpdate('COMPLETED')}
                  >
                    Mark as Completed
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={saving}
                    onClick={() => handleStatusUpdate('DISMISSED')}
                  >
                    Dismiss
                  </button>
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
