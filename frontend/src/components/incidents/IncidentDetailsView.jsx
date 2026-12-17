import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  FileText,
  History,
  MessageSquarePlus,
  ShieldAlert,
  UserCheck,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import {
  addIncidentNoteApi,
  assignIncidentApi,
  fetchIncidentDetailsApi,
  updateIncidentStatusApi,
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

function IncidentDetailsView({ incidentId, onBack }) {
  const { user } = useAuth();

  const [details, setDetails] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [feedbackMsg, setFeedbackMsg] = useState('');
  const [noteInput, setNoteInput] = useState('');
  const [resolutionInput, setResolutionInput] = useState('');

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchIncidentDetailsApi(incidentId);
      setDetails(data);
      setResolutionInput(data?.incident?.resolution_summary || '');
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load incident details.'
      );
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    loadDetails();
  }, [loadDetails]);

  const handleStatusChange = async (newStatus) => {
    if (saving) return;
    setSaving(true);
    setError('');
    setFeedbackMsg('');
    try {
      const updated = await updateIncidentStatusApi(
        incidentId,
        newStatus,
        newStatus === 'RESOLVED' ? resolutionInput : undefined
      );
      setDetails(updated);
      setFeedbackMsg(`Incident status updated to ${updated.incident.status_label}.`);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to update incident status.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!noteInput.trim() || saving) return;
    setSaving(true);
    setError('');
    setFeedbackMsg('');
    try {
      await addIncidentNoteApi(incidentId, noteInput.trim());
      setNoteInput('');
      setFeedbackMsg('Investigation note added.');
      await loadDetails();
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to add investigation note.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleAssignment = async (targetAnalystId) => {
    if (saving) return;
    setSaving(true);
    setError('');
    setFeedbackMsg('');
    try {
      const updated = await assignIncidentApi(incidentId, targetAnalystId);
      setDetails(updated);
      setFeedbackMsg(
        targetAnalystId
          ? `Incident assigned to ${updated.incident.assigned_analyst}.`
          : 'Incident unassigned.'
      );
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to update incident assignment.'
      );
    } finally {
      setSaving(false);
    }
  };

  const inc = details?.incident;
  const allowedNext = new Set(details?.allowed_next_statuses || []);

  return (
    <div className="cbl-incident-details">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div className="d-flex align-items-center gap-3">
          <button
            type="button"
            className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
            onClick={onBack}
          >
            <ArrowLeft size={15} />
            <span>Back to Incidents</span>
          </button>
          <div>
            <h1 className="cbl-dash-welcome-title fs-4 mb-0">
              {inc?.incident_title || 'Incident Investigation'}
            </h1>
            <p className="cbl-dash-welcome-sub small">
              {inc?.incident_code || incidentId}
            </p>
          </div>
        </div>
      </div>

      {error ? (
        <div className="alert alert-danger d-flex align-items-center justify-content-between rounded-4 mb-4 small">
          <div className="d-flex align-items-center gap-2">
            <AlertCircle size={16} />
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

      {feedbackMsg ? (
        <div className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-4 small">
          <CheckCircle2 size={16} />
          <span>{feedbackMsg}</span>
        </div>
      ) : null}

      {loading ? (
        <div className="cbl-dash-card">
          <div className="cbl-dash-skeleton" style={{ height: '240px' }} />
        </div>
      ) : inc ? (
        <>
          <div className="row g-3 mb-4">
            <div className="col-6 col-md-3 col-xl-2">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Status</div>
                <div className="mt-2">
                  <span
                    className={`cbl-log-status-pill ${getStatusBadgeClass(
                      inc.status
                    )}`}
                  >
                    {inc.status_label}
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-3 col-xl-2">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Severity</div>
                <div className="mt-2">
                  <span
                    className={`cbl-dash-severity-pill ${getSeverityBadgeClass(
                      inc.severity
                    )}`}
                  >
                    {inc.severity_label}
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-3 col-xl-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Category</div>
                <div className="fw-bold mt-2">{inc.category}</div>
              </div>
            </div>

            <div className="col-6 col-md-3 col-xl-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">
                  Assigned Analyst
                </div>
                <div className="d-flex align-items-center justify-content-between gap-2 mt-2">
                  <span className="fw-bold small text-truncate">
                    {inc.assigned_analyst}
                  </span>
                  {user?.id ? (
                    inc.assigned_to === user.id ? (
                      <button
                        type="button"
                        className="btn btn-sm btn-link p-0 text-decoration-none small"
                        onClick={() => handleAssignment(null)}
                        disabled={saving}
                      >
                        Unassign
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-sm btn-link p-0 text-decoration-none small d-inline-flex align-items-center gap-1"
                        onClick={() => handleAssignment(user.id)}
                        disabled={saving}
                      >
                        <UserCheck size={13} />
                        <span>Assign to Me</span>
                      </button>
                    )
                  ) : null}
                </div>
              </div>
            </div>

            <div className="col-12 col-xl-2">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Last Updated</div>
                <div className="small fw-semibold mt-2">
                  {formatDateTime(inc.updated_at)}
                </div>
              </div>
            </div>
          </div>

          <div className="row g-3 mb-4">
            <div className="col-12 col-lg-7">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-2">
                  <ShieldAlert size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">
                    Incident Overview &amp; Actions
                  </h2>
                </div>
                <p className="small mb-3">{inc.description || 'No description provided.'}</p>

                <div className="mb-3">
                  <label
                    htmlFor="inc-resolution-summary"
                    className="form-label small fw-semibold text-secondary"
                  >
                    Resolution Summary (optional when resolving)
                  </label>
                  <input
                    id="inc-resolution-summary"
                    type="text"
                    className="form-control form-control-sm"
                    placeholder="Document root cause or containment outcome..."
                    value={resolutionInput}
                    onChange={(e) => setResolutionInput(e.target.value)}
                    disabled={inc.status === 'CLOSED'}
                  />
                </div>

                <div className="d-flex flex-wrap gap-2">
                  {allowedNext.has('INVESTIGATING') ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-primary"
                      disabled={saving}
                      onClick={() => handleStatusChange('IN_PROGRESS')}
                    >
                      Mark as In Progress
                    </button>
                  ) : null}
                  {allowedNext.has('RESOLVED') ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-success"
                      disabled={saving}
                      onClick={() => handleStatusChange('RESOLVED')}
                    >
                      Mark as Resolved
                    </button>
                  ) : null}
                  {allowedNext.has('OPEN') ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-warning"
                      disabled={saving}
                      onClick={() => handleStatusChange('OPEN')}
                    >
                      Reopen Incident
                    </button>
                  ) : null}
                  {allowedNext.has('CLOSED') ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      disabled={saving}
                      onClick={() => handleStatusChange('CLOSED')}
                    >
                      Close Incident
                    </button>
                  ) : null}
                  {inc.status === 'CLOSED' ? (
                    <span className="small text-secondary d-inline-flex align-items-center gap-1">
                      <Clock size={14} /> Closed incidents are in terminal state.
                    </span>
                  ) : null}
                </div>
              </div>
            </div>

            <div className="col-12 col-lg-5">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <FileText size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">
                    Linked Security Context
                  </h2>
                </div>
                <div className="row g-3 small mb-3">
                  {[
                    [
                      'Source Alert',
                      details?.related_alert?.external_alert_id ||
                        inc.alert_id ||
                        '—',
                    ],
                    ['Source IP / Host', inc.source_ip || '—'],
                    [
                      'Source Log File',
                      details?.source_log_job?.dataset_name || '—',
                    ],
                    [
                      'Risk Level',
                      details?.risk_assessment?.risk_level || inc.severity,
                    ],
                    [
                      'RF Suspicion Score',
                      details?.related_alert?.suspicion_score !== undefined
                        ? `${Math.round(
                            Number(details.related_alert.suspicion_score) * 100
                          )} / 100`
                        : '—',
                    ],
                    [
                      'Recommendations',
                      `${(details?.recommendations || []).length} linked`,
                    ],
                  ].map(([label, val]) => (
                    <div key={label} className="col-6">
                      <div className="text-secondary fw-semibold">{label}</div>
                      <div className="fw-medium text-break">{val}</div>
                    </div>
                  ))}
                </div>
                <div className="d-flex flex-wrap gap-2 small">
                  <Link to="/threat-detection" className="btn btn-sm btn-outline-secondary">
                    Threat Detection
                  </Link>
                  <Link to="/risk-assessment" className="btn btn-sm btn-outline-secondary">
                    Risk Assessment
                  </Link>
                  <Link to="/recommendations" className="btn btn-sm btn-outline-secondary">
                    Recommendations
                  </Link>
                  <Link to="/reports" className="btn btn-sm btn-outline-secondary">
                    Reports
                  </Link>
                </div>
              </div>
            </div>
          </div>

          <div className="row g-3 mb-4">
            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <h2 className="cbl-dash-card-title mb-3">
                  Investigation Evidence
                </h2>
                {Array.isArray(details?.evidence) &&
                details.evidence.length > 0 ? (
                  <ul className="list-unstyled d-flex flex-column gap-2 small mb-3">
                    {details.evidence.map((ev, idx) => (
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
                  <p className="text-secondary small mb-3">
                    No automated behavioral evidence items recorded on source alert.
                  </p>
                )}

                {details?.parsed_log_record?.raw_content ? (
                  <div>
                    <div className="small text-secondary fw-semibold mb-1">
                      Original Parsed Log Record
                    </div>
                    <pre className="cbl-log-raw-box mb-0">
                      {details.parsed_log_record.raw_content}
                    </pre>
                  </div>
                ) : null}
              </div>
            </div>

            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <MessageSquarePlus size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">Investigation Notes</h2>
                </div>

                <form onSubmit={handleAddNote} className="mb-3">
                  <div className="input-group input-group-sm">
                    <input
                      type="text"
                      className="form-control"
                      placeholder="Add an investigation observation..."
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      disabled={saving}
                      aria-label="Add investigation note"
                    />
                    <button
                      type="submit"
                      className="btn btn-primary cbl-log-upload-btn"
                      disabled={saving || !noteInput.trim()}
                    >
                      Add Note
                    </button>
                  </div>
                </form>

                {Array.isArray(details?.notes) && details.notes.length > 0 ? (
                  <ul className="list-unstyled mb-0 d-flex flex-column gap-2 small">
                    {details.notes.map((n) => (
                      <li key={n.id} className="p-2 rounded-3 bg-light border">
                        <div className="d-flex justify-content-between text-secondary mb-1">
                          <span className="fw-semibold text-dark">
                            {n.author_name || 'SOC Analyst'}
                          </span>
                          <span>{formatDateTime(n.created_at)}</span>
                        </div>
                        <div>{n.note_content}</div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-secondary small mb-0">
                    No investigation notes added yet.
                  </p>
                )}
              </div>
            </div>
          </div>

          <div className="cbl-dash-card">
            <div className="d-flex align-items-center gap-2 mb-3">
              <History size={18} className="text-primary" />
              <h2 className="cbl-dash-card-title">Incident Activity History</h2>
            </div>
            {Array.isArray(details?.activity_history) &&
            details.activity_history.length > 0 ? (
              <ul className="list-unstyled mb-0 d-flex flex-column gap-2 small">
                {details.activity_history.map((act) => (
                  <li
                    key={act.id}
                    className="d-flex flex-wrap justify-content-between gap-2 p-2 rounded-3 bg-light border"
                  >
                    <div>
                      <span className="fw-semibold">
                        {act.actor_name || 'SOC Analyst'}
                      </span>{' '}
                      — {act.description}
                    </div>
                    <span className="text-secondary">
                      {formatDateTime(act.created_at)}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-secondary small mb-0">No activity recorded yet.</p>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}

export default IncidentDetailsView;
