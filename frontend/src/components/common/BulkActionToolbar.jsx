import { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ShieldCheck,
  SlidersHorizontal,
  UserPlus,
  X,
  XCircle,
} from 'lucide-react';
import { bulkAlertActionApi } from '../../services/api';

const ACTION_LABELS = {
  MARK_OK: 'Mark as OK (Reviewed & Acknowledged)',
  TAKE_ACTION: 'Take Response Action',
  ASSIGN: 'Assign to Analyst',
  DISMISS: 'Dismiss / Close Alerts',
};

const TAKE_ACTION_OPTIONS = [
  { value: 'CREATE_INCIDENT', label: 'Create Security Incidents' },
  { value: 'CONFIRMED_MALICIOUS', label: 'Confirm Malicious' },
  { value: 'CONFIRMED_BENIGN', label: 'Confirm Benign' },
  { value: 'PENDING_REVIEW', label: 'Reset to Pending Review' },
];

export function formatAnalystReviewLabel(analystStatus) {
  const norm = String(analystStatus || 'PENDING_REVIEW').toUpperCase();
  if (norm === 'INCONCLUSIVE') return 'Reviewed / OK';
  if (norm === 'CONFIRMED_MALICIOUS') return 'Confirmed Malicious';
  if (norm === 'CONFIRMED_BENIGN') return 'Confirmed Benign';
  return 'Pending Review';
}

function BulkActionToolbar({
  selectedIds = [],
  idField = 'alert_ids',
  analysisJobId = '',
  totalMatching = 0,
  allPageSelected = false,
  onSelectAllMatching = null,
  onClearSelection,
  onCompleted,
  currentUserId = '',
}) {
  const [modalAction, setModalAction] = useState(null);
  const [targetStatus, setTargetStatus] = useState('CREATE_INCIDENT');
  const [assignedTo, setAssignedTo] = useState(currentUserId || '');
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [modalError, setModalError] = useState('');
  const [resultSummary, setResultSummary] = useState(null);

  const selectedCount = selectedIds.length;
  if (selectedCount === 0 && !resultSummary) return null;

  const openModal = (actionKey) => {
    setModalAction(actionKey);
    setModalError('');
    setReason('');
    setAssignedTo(currentUserId || '');
    setTargetStatus('CREATE_INCIDENT');
  };

  const closeModal = () => {
    if (submitting) return;
    setModalAction(null);
    setModalError('');
  };

  const handleConfirm = async () => {
    if (submitting || !modalAction) return;
    if (modalAction === 'DISMISS' && !reason.trim()) {
      setModalError('A dismissal reason is required.');
      return;
    }

    setSubmitting(true);
    setModalError('');
    try {
      const payload = {
        action: modalAction,
        [idField]: selectedIds,
      };
      if (analysisJobId) payload.analysis_job_id = analysisJobId;
      if (modalAction === 'TAKE_ACTION') payload.target_status = targetStatus;
      if (modalAction === 'ASSIGN' && assignedTo.trim()) {
        payload.assigned_to = assignedTo.trim();
      }
      if (modalAction === 'DISMISS') payload.reason = reason.trim();

      const res = await bulkAlertActionApi(payload);
      setResultSummary(res);
      setModalAction(null);
      if (onCompleted) {
        await onCompleted(res);
      }
    } catch (err) {
      setModalError(
        err?.response?.data?.detail ||
          err?.message ||
          'Bulk action failed. Please try again.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <>
      {resultSummary ? (
        <div
          className={`alert ${
            resultSummary.failed_count > 0 ? 'alert-warning' : 'alert-success'
          } rounded-4 mb-3 small`}
          role="status"
        >
          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div className="d-flex align-items-center gap-2">
              {resultSummary.failed_count > 0 ? (
                <AlertCircle size={16} />
              ) : (
                <CheckCircle2 size={16} />
              )}
              <span>
                <strong>Bulk {resultSummary.action}</strong> completed:{' '}
                <strong>{resultSummary.succeeded_count}</strong> succeeded,{' '}
                <strong>{resultSummary.failed_count}</strong> failed.
              </span>
            </div>
            <button
              type="button"
              className="btn-close btn-sm"
              aria-label="Dismiss bulk result"
              onClick={() => setResultSummary(null)}
            />
          </div>
          {Array.isArray(resultSummary.failed) && resultSummary.failed.length > 0 ? (
            <ul className="mb-0 mt-2 ps-3">
              {resultSummary.failed.slice(0, 8).map((f, idx) => (
                <li key={`${f.id}-${idx}`}>
                  <code>{f.id}</code>: {f.reason}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {selectedCount > 0 ? (
        <div
          className="cbl-dash-card mb-3 py-2 px-3 border border-primary border-opacity-25 bg-light"
          role="region"
          aria-label="Bulk actions toolbar"
        >
          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div className="d-flex flex-wrap align-items-center gap-2">
              <span className="badge rounded-pill text-bg-primary px-3 py-2">
                {selectedCount} selected
              </span>

              {allPageSelected &&
              onSelectAllMatching &&
              totalMatching > selectedCount ? (
                <button
                  type="button"
                  className="btn btn-sm btn-link p-0 text-decoration-none fw-semibold"
                  onClick={onSelectAllMatching}
                >
                  Select all {totalMatching} matching
                </button>
              ) : null}

              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1 rounded-3"
                onClick={onClearSelection}
              >
                <X size={13} />
                <span>Clear</span>
              </button>
            </div>

            <div className="d-flex flex-wrap align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-success d-inline-flex align-items-center gap-1 rounded-3"
                onClick={() => openModal('MARK_OK')}
              >
                <ShieldCheck size={14} />
                <span>Mark as OK</span>
              </button>

              <button
                type="button"
                className="btn btn-sm btn-primary d-inline-flex align-items-center gap-1 rounded-3"
                onClick={() => openModal('TAKE_ACTION')}
              >
                <SlidersHorizontal size={14} />
                <span>Take Action</span>
              </button>

              <button
                type="button"
                className="btn btn-sm btn-outline-primary d-inline-flex align-items-center gap-1 rounded-3"
                onClick={() => openModal('ASSIGN')}
              >
                <UserPlus size={14} />
                <span>Assign</span>
              </button>

              <button
                type="button"
                className="btn btn-sm btn-outline-danger d-inline-flex align-items-center gap-1 rounded-3"
                onClick={() => openModal('DISMISS')}
              >
                <XCircle size={14} />
                <span>Dismiss / Close</span>
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {modalAction ? (
        <div
          className="modal d-block"
          tabIndex={-1}
          role="dialog"
          aria-modal="true"
          style={{ backgroundColor: 'rgba(17, 21, 46, 0.45)' }}
        >
          <div className="modal-dialog modal-dialog-centered">
            <div className="modal-content rounded-4 border-0 shadow">
              <div className="modal-header border-bottom-0 pb-0">
                <h2 className="modal-title h6 fw-bold">
                  Confirm Bulk Action: {ACTION_LABELS[modalAction]}
                </h2>
                <button
                  type="button"
                  className="btn-close"
                  aria-label="Close"
                  onClick={closeModal}
                  disabled={submitting}
                />
              </div>
              <div className="modal-body small">
                <p className="mb-3">
                  You are about to apply <strong>{ACTION_LABELS[modalAction]}</strong> to{' '}
                  <strong>{selectedCount}</strong> selected record(s). Existing ML
                  classifications, scores, and log evidence will be preserved.
                </p>

                {modalAction === 'TAKE_ACTION' ? (
                  <div className="mb-3">
                    <label htmlFor="bulk-take-action" className="form-label fw-semibold">
                      Response Action
                    </label>
                    <select
                      id="bulk-take-action"
                      className="form-select form-select-sm"
                      value={targetStatus}
                      onChange={(e) => setTargetStatus(e.target.value)}
                    >
                      {TAKE_ACTION_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                ) : null}

                {modalAction === 'ASSIGN' ? (
                  <div className="mb-3">
                    <label htmlFor="bulk-assign-to" className="form-label fw-semibold">
                      Analyst User ID (defaults to your account)
                    </label>
                    <input
                      id="bulk-assign-to"
                      type="text"
                      className="form-control form-control-sm"
                      value={assignedTo}
                      onChange={(e) => setAssignedTo(e.target.value)}
                      placeholder="Analyst UUID"
                    />
                  </div>
                ) : null}

                {modalAction === 'DISMISS' ? (
                  <div className="mb-3">
                    <label htmlFor="bulk-dismiss-reason" className="form-label fw-semibold">
                      Dismissal Reason (required)
                    </label>
                    <textarea
                      id="bulk-dismiss-reason"
                      className="form-control form-control-sm"
                      rows={2}
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder="e.g., Authorized vulnerability scan / planned maintenance"
                    />
                  </div>
                ) : null}

                {modalError ? (
                  <div className="alert alert-danger py-2 mb-0">{modalError}</div>
                ) : null}
              </div>
              <div className="modal-footer border-top-0 pt-0">
                <button
                  type="button"
                  className="btn btn-sm btn-outline-secondary rounded-3"
                  onClick={closeModal}
                  disabled={submitting}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary rounded-3"
                  onClick={handleConfirm}
                  disabled={submitting}
                >
                  {submitting ? 'Executing...' : `Confirm (${selectedCount})`}
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}

export default BulkActionToolbar;
