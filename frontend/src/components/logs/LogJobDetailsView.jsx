import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Download,
  FileText,
  Search,
  X,
} from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { useDebouncedValue } from '../../hooks/useDebouncedValue';
import { downloadLogJobFileApi, fetchLogJobDetailsApi } from '../../services/api';
import BulkActionToolbar from '../common/BulkActionToolbar';

function formatTimestamp(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '—';
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getStatusBadgeClass(statusLabel) {
  const norm = String(statusLabel || '').toLowerCase();
  if (norm === 'completed') return 'is-completed';
  if (norm === 'failed') return 'is-failed';
  if (norm === 'processing') return 'is-processing';
  return 'is-uploaded';
}

function getDetectionBadgeClass(detectionStatus, riskLevel) {
  const risk = String(riskLevel || '').toUpperCase();
  if (risk === 'CRITICAL' || risk === 'HIGH') return 'is-high';
  if (risk === 'MEDIUM') return 'is-medium';
  if (String(detectionStatus || '').toUpperCase() === 'SUSPICIOUS') return 'is-medium';
  return 'is-low';
}

function LogJobDetailsView({ jobId, onBack }) {
  const { user } = useAuth();
  const [job, setJob] = useState(null);
  const [records, setRecords] = useState([]);
  const [totalMatching, setTotalMatching] = useState(0);
  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebouncedValue(searchQuery, 280);
  const [parseFilter, setParseFilter] = useState('ALL');
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [selectedRecordIds, setSelectedRecordIds] = useState([]);
  const [downloading, setDownloading] = useState(false);

  const pageSize = 25;

  useEffect(() => {
    setSelectedRecordIds([]);
  }, [jobId, debouncedSearch, parseFilter, page]);

  const loadDetails = useCallback(async (signal) => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchLogJobDetailsApi(
        jobId,
        {
          q: debouncedSearch,
          parse_status: parseFilter,
          limit: pageSize,
          offset: page * pageSize,
        },
        { signal }
      );
      setJob(data.job || null);
      setRecords(data.records || []);
      setTotalMatching(Number(data.total_matching ?? data.total ?? 0));
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setError(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Failed to load log analysis job details.'
      );
    } finally {
      setLoading(false);
    }
  }, [jobId, debouncedSearch, parseFilter, page]);

  useEffect(() => {
    const controller = new AbortController();
    loadDetails(controller.signal);
    return () => controller.abort();
  }, [loadDetails]);

  const handleDownload = async () => {
    if (!job || downloading) return;
    setDownloading(true);
    try {
      const blob = await downloadLogJobFileApi(job.id);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = job.dataset_name || 'uploaded_log.txt';
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to download the original log file.'
      );
    } finally {
      setDownloading(false);
    }
  };

  const totalPages = Math.max(1, Math.ceil(totalMatching / pageSize));
  const totalCount =
    job?.total_records ||
    Number(job?.records_processed || 0) + Number(job?.failed_records || 0);

  return (
    <div className="cbl-log-details">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div className="d-flex align-items-center gap-3">
          <button
            type="button"
            className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
            onClick={onBack}
          >
            <ArrowLeft size={15} />
            <span>Back to Log Analysis</span>
          </button>
          <div>
            <h1 className="cbl-dash-welcome-title fs-4 mb-0">
              {job?.dataset_name || 'Log Analysis Details'}
            </h1>
            <p className="cbl-dash-welcome-sub small">
              Inspect parsed log records, processing metadata, and detection flags.
            </p>
          </div>
        </div>

        <button
          type="button"
          className="btn btn-sm btn-outline-primary d-inline-flex align-items-center gap-2 rounded-3"
          onClick={handleDownload}
          disabled={!job || downloading}
        >
          <Download size={15} />
          <span>{downloading ? 'Downloading...' : 'Download Original'}</span>
        </button>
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
            onClick={() => loadDetails()}
          >
            Retry
          </button>
        </div>
      ) : null}

      <div className="row g-3 mb-4">
        <div className="col-6 col-md-4 col-xl-2">
          <div className="cbl-dash-card h-100 py-3">
            <div className="small text-secondary fw-semibold">Status</div>
            <div className="mt-2">
              <span
                className={`cbl-log-status-pill ${getStatusBadgeClass(
                  job?.status_label
                )}`}
              >
                {job?.status_label || '—'}
              </span>
            </div>
          </div>
        </div>
        <div className="col-6 col-md-4 col-xl-2">
          <div className="cbl-dash-card h-100 py-3">
            <div className="small text-secondary fw-semibold">Source</div>
            <div className="fw-bold mt-2">{job?.source_label || '—'}</div>
          </div>
        </div>
        <div className="col-6 col-md-4 col-xl-2">
          <div className="cbl-dash-card h-100 py-3">
            <div className="small text-secondary fw-semibold">Total Records</div>
            <div className="fw-bold fs-5 mt-1">{totalCount.toLocaleString()}</div>
          </div>
        </div>
        <div className="col-6 col-md-4 col-xl-2">
          <div className="cbl-dash-card h-100 py-3">
            <div className="small text-secondary fw-semibold">Parsed</div>
            <div className="fw-bold fs-5 mt-1 text-success">
              {Number(job?.records_processed || 0).toLocaleString()}
            </div>
          </div>
        </div>
        <div className="col-6 col-md-4 col-xl-2">
          <div className="cbl-dash-card h-100 py-3">
            <div className="small text-secondary fw-semibold">Failed</div>
            <div className="fw-bold fs-5 mt-1 text-danger">
              {Number(job?.failed_records || 0).toLocaleString()}
            </div>
          </div>
        </div>
        <div className="col-6 col-md-4 col-xl-2">
          <div className="cbl-dash-card h-100 py-3">
            <div className="small text-secondary fw-semibold">Processed At</div>
            <div className="small fw-semibold mt-2">
              {formatTimestamp(job?.completed_at || job?.created_at)}
            </div>
          </div>
        </div>
      </div>

      {job?.error_message ? (
        <div className="alert alert-warning rounded-4 mb-4">
          <strong>Processing Error:</strong> {job.error_message}
        </div>
      ) : null}

      <div className="cbl-dash-card mb-4">
        <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
          <div className="d-flex align-items-center gap-2">
            <FileText size={18} className="text-primary" />
            <h2 className="cbl-dash-card-title">Parsed Log Records</h2>
          </div>

          <div className="d-flex flex-wrap align-items-center gap-2">
            <div className="cbl-log-filter-search">
              <Search size={14} className="cbl-log-filter-icon" />
              <input
                type="search"
                className="form-control form-control-sm ps-4"
                placeholder="Search IP, user, message..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(0);
                }}
                aria-label="Search parsed log records"
              />
            </div>

            <select
              className="form-select form-select-sm"
              style={{ width: 'auto' }}
              value={parseFilter}
              onChange={(e) => {
                setParseFilter(e.target.value);
                setPage(0);
              }}
              aria-label="Filter by parse status"
            >
              <option value="ALL">All Records</option>
              <option value="PARSED">Parsed Only</option>
              <option value="MALFORMED">Malformed Only</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="cbl-dash-skeleton" style={{ height: '220px' }} />
        ) : records.length === 0 ? (
          <p className="text-secondary text-center py-4 mb-0">
            No parsed log records match the current filter.
          </p>
        ) : (
          <>
            <BulkActionToolbar
              selectedIds={selectedRecordIds}
              idField="record_ids"
              analysisJobId={jobId}
              totalMatching={totalMatching}
              allPageSelected={
                records.length > 0 &&
                records.every((rec) => selectedRecordIds.includes(rec.record_id))
              }
              onClearSelection={() => setSelectedRecordIds([])}
              onCompleted={async () => {
                setSelectedRecordIds([]);
                await loadDetails();
              }}
              currentUserId={user?.id || ''}
            />

            <div className="table-responsive">
              <table className="cbl-dash-table">
                <thead>
                  <tr>
                    <th style={{ width: '36px' }}>
                      <input
                        type="checkbox"
                        className="form-check-input"
                        aria-label="Select all log records on page"
                        checked={
                          records.length > 0 &&
                          records.every((rec) => selectedRecordIds.includes(rec.record_id))
                        }
                        onChange={(e) => {
                          const pageRids = records.map((r) => r.record_id).filter(Boolean);
                          if (e.target.checked) {
                            setSelectedRecordIds((prev) =>
                              Array.from(new Set([...prev, ...pageRids]))
                            );
                          } else {
                            setSelectedRecordIds((prev) =>
                              prev.filter((rid) => !pageRids.includes(rid))
                            );
                          }
                        }}
                      />
                    </th>
                    <th>#</th>
                    <th>Timestamp</th>
                    <th>Source IP / Host</th>
                    <th>Username</th>
                    <th>Event</th>
                    <th>Status</th>
                    <th>Detection</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((rec) => (
                    <tr
                      key={rec.id || rec.row_number}
                      className={
                        selectedRecord?.row_number === rec.row_number
                          ? 'table-active'
                          : ''
                      }
                    >
                      <td>
                        <input
                          type="checkbox"
                          className="form-check-input"
                          aria-label={`Select log record ${rec.row_number}`}
                          checked={selectedRecordIds.includes(rec.record_id)}
                          onChange={(e) => {
                            const rid = rec.record_id;
                            if (!rid) return;
                            if (e.target.checked) {
                              setSelectedRecordIds((prev) =>
                                prev.includes(rid) ? prev : [...prev, rid]
                              );
                            } else {
                              setSelectedRecordIds((prev) =>
                                prev.filter((item) => item !== rid)
                              );
                            }
                          }}
                        />
                      </td>
                      <td>{rec.row_number}</td>
                      <td className="text-nowrap">
                        {formatTimestamp(rec.event_timestamp)}
                      </td>
                      <td className="text-nowrap">
                        {rec.source_ip || rec.source_computer || '—'}
                      </td>
                      <td className="text-nowrap">{rec.username || '—'}</td>
                      <td>{rec.event_type || '—'}</td>
                      <td>{rec.status || rec.action || rec.parse_status || '—'}</td>
                      <td>
                        <span
                          className={`cbl-dash-severity-pill ${getDetectionBadgeClass(
                            rec.detection_status,
                            rec.risk_level
                          )}`}
                        >
                          {rec.risk_level || rec.detection_status || '—'}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-link p-0 text-decoration-none fw-semibold"
                          onClick={() => setSelectedRecord(rec)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="d-flex align-items-center justify-content-between mt-3 pt-2 border-top">
              <span className="small text-secondary">
                Showing {records.length} of {totalMatching} matching record(s)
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

      {selectedRecord ? (
        <div className="cbl-dash-card">
          <div className="d-flex align-items-center justify-content-between mb-3">
            <h3 className="cbl-dash-card-title">
              Record #{selectedRecord.row_number} Inspection
            </h3>
            <button
              type="button"
              className="btn btn-sm btn-light border"
              onClick={() => setSelectedRecord(null)}
              aria-label="Close record inspection"
            >
              <X size={15} />
            </button>
          </div>

          <div className="row g-3 small">
            {[
              ['Record ID', selectedRecord.record_id],
              ['Timestamp', formatTimestamp(selectedRecord.event_timestamp)],
              ['Source IP', selectedRecord.source_ip],
              ['Destination IP', selectedRecord.destination_ip],
              ['Source Host', selectedRecord.source_computer],
              ['Destination Host', selectedRecord.destination_computer],
              ['Username', selectedRecord.username],
              ['Event Type', selectedRecord.event_type],
              ['Protocol', selectedRecord.protocol],
              ['Source Port', selectedRecord.source_port],
              ['Destination Port', selectedRecord.destination_port],
              ['Action', selectedRecord.action],
              ['Status', selectedRecord.status],
              ['Message', selectedRecord.message],
              ['Parse Status', selectedRecord.parse_status],
              ['Detection Status', selectedRecord.detection_status],
              ['Risk Level', selectedRecord.risk_level],
            ].map(([label, val]) => (
              <div key={label} className="col-6 col-md-4 col-lg-3">
                <div className="text-secondary fw-semibold">{label}</div>
                <div className="fw-medium text-break">
                  {val === null || val === undefined || val === '' ? '—' : val}
                </div>
              </div>
            ))}
          </div>

          {selectedRecord.parse_error ? (
            <div className="alert alert-danger py-2 small mt-3 mb-0">
              <strong>Parse Error:</strong> {selectedRecord.parse_error}
            </div>
          ) : null}

          <div className="mt-3">
            <div className="small text-secondary fw-semibold mb-1">
              Raw Log Content
            </div>
            <pre className="cbl-log-raw-box mb-0">
              {selectedRecord.raw_content || '—'}
            </pre>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default LogJobDetailsView;
