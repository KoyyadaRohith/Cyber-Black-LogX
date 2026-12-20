import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, ClipboardList, MessageSquarePlus, UserCheck } from 'lucide-react';
import { fetchLogSetActivityApi, updateLogSetInvestigationApi } from '../../services/api';

const STATUS_OPTIONS = [
  { value: 'ACTIVE', label: 'Active' },
  { value: 'IN_PROGRESS', label: 'In Progress' },
  { value: 'CONTAINED', label: 'Contained' },
  { value: 'RESOLVED', label: 'Resolved' },
  { value: 'COMPLETED', label: 'Completed' },
  { value: 'CLOSED', label: 'Closed' },
];

export default function LogSetInvestigationPanel({ logSetId, logSetName, onUpdated }) {
  const [activityData, setActivityData] = useState(null);
  const [status, setStatus] = useState('ACTIVE');
  const [assignedTo, setAssignedTo] = useState('');
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState('');

  const loadActivity = useCallback(async () => {
    if (!logSetId) return;
    try {
      const data = await fetchLogSetActivityApi(logSetId);
      setActivityData(data);
      if (data?.status) setStatus(data.status);
      setAssignedTo(data?.assigned_to || '');
    } catch {
      // Non-fatal
    }
  }, [logSetId]);

  useEffect(() => {
    loadActivity();
  }, [loadActivity]);

  const handleSave = async (e) => {
    e.preventDefault();
    if (!logSetId || saving) return;
    setSaving(true);
    setError('');
    setFeedback('');
    try {
      await updateLogSetInvestigationApi(logSetId, {
        status,
        assigned_to: assignedTo,
        ...(note.trim() ? { note: note.trim() } : {}),
      });
      setNote('');
      setFeedback('Log Set investigation updated.');
      await loadActivity();
      onUpdated?.();
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || 'Unable to update Log Set investigation.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="cbl-dash-card mb-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <div className="d-flex align-items-center gap-2">
          <ClipboardList size={17} className="text-primary" />
          <h3 className="cbl-dash-card-title mb-0">
            Log Set Investigation Actions {logSetName ? `— ${logSetName}` : ''}
          </h3>
        </div>
        <span className="badge bg-light text-dark border">Primary Investigation Record</span>
      </div>

      <form onSubmit={handleSave} className="row g-2 align-items-end mb-3">
        <div className="col-12 col-md-3">
          <label className="form-label small fw-semibold mb-1">Investigation Status</label>
          <select
            className="form-select form-select-sm"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            aria-label="Log Set investigation status"
          >
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="col-12 col-md-3">
          <label className="form-label small fw-semibold mb-1 d-flex align-items-center gap-1">
            <UserCheck size={13} />
            Assigned Analyst
          </label>
          <input
            type="text"
            className="form-control form-control-sm"
            placeholder="Analyst name or email..."
            value={assignedTo}
            onChange={(e) => setAssignedTo(e.target.value)}
            aria-label="Assigned analyst"
          />
        </div>

        <div className="col-12 col-md-4">
          <label className="form-label small fw-semibold mb-1 d-flex align-items-center gap-1">
            <MessageSquarePlus size={13} />
            Investigation Note
          </label>
          <input
            type="text"
            className="form-control form-control-sm"
            placeholder="Add Log Set investigation note..."
            value={note}
            onChange={(e) => setNote(e.target.value)}
            aria-label="Log Set investigation note"
          />
        </div>

        <div className="col-12 col-md-2">
          <button type="submit" className="btn btn-primary btn-sm w-100" disabled={saving}>
            {saving ? 'Saving...' : 'Save Action'}
          </button>
        </div>
      </form>

      {feedback ? (
        <div className="alert alert-success py-1 px-2 small d-inline-flex align-items-center gap-1 mb-2">
          <CheckCircle2 size={14} />
          <span>{feedback}</span>
        </div>
      ) : null}
      {error ? <div className="alert alert-danger py-1 px-2 small mb-2">{error}</div> : null}

      {activityData?.notes?.length > 0 ? (
        <div className="small border-top pt-2 mt-1">
          <div className="fw-semibold text-secondary mb-1">Recent Investigation Notes</div>
          <ul className="list-unstyled mb-0">
            {activityData.notes.slice(0, 3).map((n) => (
              <li key={n.id} className="mb-1">
                <strong>{n.author}:</strong> {n.note}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
