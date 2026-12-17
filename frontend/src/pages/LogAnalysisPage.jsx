import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  FileSpreadsheet,
  FileText,
  RefreshCw,
  Search,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import LogJobDetailsView from '../components/logs/LogJobDetailsView';
import { useSettings } from '../context/SettingsContext';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import {
  deleteLogJobApi,
  fetchLogJobsApi,
  fetchSampleLogsApi,
  uploadLogFileApi,
} from '../services/api';

const ALLOWED_EXTENSIONS = ['.log', '.csv', '.txt'];
const MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024;

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatProcessedAt(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '—';
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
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

function validateClientFile(file) {
  if (!file) return 'Please select a log file.';
  const lowerName = (file.name || '').toLowerCase();
  const hasValidExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  if (!hasValidExt) {
    return 'Unsupported file format. Please select a .log, .csv, or .txt file.';
  }
  if (file.size === 0) {
    return 'Selected file is empty.';
  }
  if (file.size > MAX_FILE_SIZE_BYTES) {
    return 'Selected file exceeds the 100 MB maximum file size limit.';
  }
  return '';
}

function LogAnalysisPage() {
  const fileInputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [loadingSample, setLoadingSample] = useState(false);
  const [validationError, setValidationError] = useState('');
  const [uploadResult, setUploadResult] = useState(null);

  const { settings } = useSettings();
  const [jobs, setJobs] = useState([]);
  const [totalJobs, setTotalJobs] = useState(0);
  const [loadingJobs, setLoadingJobs] = useState(true);
  const [jobsError, setJobsError] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebouncedValue(searchQuery, 280);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortOrder, setSortOrder] = useState('newest');
  const [page, setPage] = useState(0);
  const [activeJobId, setActiveJobId] = useState(null);
  const [deletingJobId, setDeletingJobId] = useState('');

  const pageSize = Number(settings?.application?.table_page_size || 25);

  const loadJobs = useCallback(async (signal) => {
    setLoadingJobs(true);
    setJobsError('');
    try {
      const data = await fetchLogJobsApi(
        {
          search: debouncedSearch,
          status: statusFilter,
          sort: sortOrder,
          limit: pageSize,
          offset: page * pageSize,
        },
        { signal }
      );
      setJobs(data.jobs || []);
      setTotalJobs(Number(data.total || 0));
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setJobsError(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load processed logs.'
      );
    } finally {
      setLoadingJobs(false);
    }
  }, [debouncedSearch, statusFilter, sortOrder, page, pageSize]);

  useEffect(() => {
    const controller = new AbortController();
    loadJobs(controller.signal);
    return () => controller.abort();
  }, [loadJobs]);

  const handleDeleteJob = async (e, job) => {
    e.stopPropagation();
    if (!job?.id || deletingJobId) return;
    setDeletingJobId(job.id);
    setJobsError('');
    try {
      await deleteLogJobApi(job.id);
      if (activeJobId === job.id) {
        setActiveJobId(null);
      }
      setJobs((prev) => prev.filter((item) => item.id !== job.id));
      setTotalJobs((prev) => Math.max(0, prev - 1));
    } catch (err) {
      setJobsError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to remove log analysis job.'
      );
    } finally {
      setDeletingJobId('');
    }
  };

  const handleSelectFile = (file) => {
    setUploadResult(null);
    const errMsg = validateClientFile(file);
    if (errMsg) {
      setValidationError(errMsg);
      setSelectedFile(null);
      return;
    }
    setValidationError('');
    setSelectedFile(file);
  };

  const handleFileInputChange = (e) => {
    const file = e.target.files?.[0];
    if (file) {
      handleSelectFile(file);
    }
    e.target.value = '';
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (uploading) return;
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      handleSelectFile(file);
    }
  };

  const handleUploadSubmit = async () => {
    if (!selectedFile || uploading) return;
    const errMsg = validateClientFile(selectedFile);
    if (errMsg) {
      setValidationError(errMsg);
      return;
    }

    setUploading(true);
    setUploadProgress(0);
    setValidationError('');
    setUploadResult(null);

    try {
      const data = await uploadLogFileApi(selectedFile, (evt) => {
        if (evt.total) {
          setUploadProgress(Math.min(100, Math.round((evt.loaded / evt.total) * 100)));
        }
      });
      setUploadProgress(100);
      setUploadResult(data);
      setSelectedFile(null);
      setPage(0);
      await loadJobs();
    } catch (err) {
      setValidationError(
        err?.response?.data?.detail ||
          err?.message ||
          'Log upload and processing failed.'
      );
    } finally {
      setUploading(false);
    }
  };

  const handleLoadSampleLogs = async () => {
    if (loadingSample || uploading) return;
    setLoadingSample(true);
    setValidationError('');
    setUploadResult(null);
    try {
      const sample = await fetchSampleLogsApi();
      const file = new File([sample.csv_content], sample.filename || 'sample_auth_logs.csv', {
        type: sample.content_type || 'text/csv',
      });
      setSelectedFile(file);
    } catch (err) {
      setValidationError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load sample logs from the server.'
      );
    } finally {
      setLoadingSample(false);
    }
  };

  if (activeJobId) {
    return (
      <LogJobDetailsView
        jobId={activeJobId}
        onBack={() => {
          setActiveJobId(null);
          loadJobs();
        }}
      />
    );
  }

  const totalPages = Math.max(1, Math.ceil(totalJobs / pageSize));

  return (
    <div className="cbl-log-analysis-page">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-3 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title">Log Analysis</h1>
          <p className="cbl-dash-welcome-sub">
            Upload, process and analyze security logs.
          </p>
        </div>

        <div className="d-flex align-items-center gap-2">
          <button
            type="button"
            className="btn btn-outline-secondary d-inline-flex align-items-center gap-2 rounded-3 cbl-log-sample-btn"
            onClick={handleLoadSampleLogs}
            disabled={loadingSample || uploading}
          >
            <FileSpreadsheet size={16} />
            <span>{loadingSample ? 'Loading Sample...' : 'Sample Logs'}</span>
          </button>

          <button
            type="button"
            className="btn btn-primary d-inline-flex align-items-center gap-2 rounded-3 cbl-log-upload-btn"
            onClick={() => fileInputRef.current?.click()}
            disabled={uploading}
          >
            <UploadCloud size={16} />
            <span>Upload Logs</span>
          </button>
        </div>
      </div>

      <input
        ref={fileInputRef}
        type="file"
        accept=".log,.csv,.txt,text/plain,text/csv"
        className="d-none"
        onChange={handleFileInputChange}
        aria-label="Choose security log file"
      />

      <div className="cbl-dash-card mb-4">
        <div
          role="button"
          tabIndex={0}
          aria-label="Drag and drop log files here or click to browse"
          className={`cbl-log-dropzone${dragActive ? ' is-dragging' : ''}`}
          onClick={() => {
            if (!uploading) fileInputRef.current?.click();
          }}
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && !uploading) {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          onDragEnter={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDragActive(true);
          }}
          onDragOver={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDragActive(true);
          }}
          onDragLeave={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setDragActive(false);
          }}
          onDrop={handleDrop}
        >
          <span className="cbl-log-dropzone-icon">
            <UploadCloud size={28} />
          </span>
          <div className="fw-bold fs-5 mt-3">Drag &amp; drop log files here</div>
          <div className="text-secondary small mt-1">or click to browse</div>
          <div className="text-secondary small mt-2">
            Supports: .log, .csv, .txt (Max 100 MB)
          </div>
        </div>

        {selectedFile ? (
          <div className="cbl-log-selected-bar mt-3">
            <div className="d-flex align-items-center gap-2 min-w-0">
              <FileText size={18} className="text-primary flex-shrink-0" />
              <div className="text-truncate fw-semibold">{selectedFile.name}</div>
              <span className="badge rounded-pill text-bg-light border text-secondary">
                {formatBytes(selectedFile.size)}
              </span>
            </div>

            <div className="d-flex align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                onClick={() => setSelectedFile(null)}
                disabled={uploading}
                aria-label="Remove selected file"
              >
                <X size={14} />
                <span>Remove</span>
              </button>

              <button
                type="button"
                className="btn btn-sm btn-primary cbl-log-upload-btn"
                onClick={handleUploadSubmit}
                disabled={uploading}
              >
                {uploading ? 'Processing...' : 'Analyze & Upload'}
              </button>
            </div>
          </div>
        ) : null}

        {uploading ? (
          <div className="mt-3">
            <div className="d-flex justify-content-between small text-secondary mb-1">
              <span>
                {uploadProgress < 100
                  ? 'Uploading log file...'
                  : 'Parsing records & running ML threat detection...'}
              </span>
              <span>{uploadProgress}%</span>
            </div>
            <div className="progress" style={{ height: '8px' }}>
              <div
                className="progress-bar progress-bar-striped progress-bar-animated"
                role="progressbar"
                style={{ width: `${uploadProgress}%`, backgroundColor: '#623BFF' }}
                aria-valuenow={uploadProgress}
                aria-valuemin={0}
                aria-valuemax={100}
              />
            </div>
          </div>
        ) : null}

        {validationError ? (
          <div
            className="alert alert-danger d-flex align-items-center gap-2 rounded-3 mt-3 mb-0 small"
            role="alert"
          >
            <AlertCircle size={16} className="flex-shrink-0" />
            <span>{validationError}</span>
          </div>
        ) : null}

        {uploadResult?.job ? (
          <div
            className="alert alert-success d-flex flex-wrap align-items-center justify-content-between gap-2 rounded-3 mt-3 mb-0 small"
            role="status"
          >
            <div className="d-flex align-items-center gap-2">
              <CheckCircle2 size={16} className="flex-shrink-0" />
              <span>
                <strong>{uploadResult.job.dataset_name}</strong> processed:{' '}
                {uploadResult.summary?.parsed_records ?? 0} parsed,{' '}
                {uploadResult.summary?.failed_records ?? 0} malformed,{' '}
                {uploadResult.summary?.flagged_records ?? 0} suspicious/flagged.
              </span>
            </div>
            <div className="d-flex flex-wrap gap-2">
              <Link to="/threat-detection" className="btn btn-sm btn-outline-success">
                Run Threat Detection
              </Link>
              <button
                type="button"
                className="btn btn-sm btn-success"
                onClick={() => setActiveJobId(uploadResult.job.id)}
              >
                View Details
              </button>
            </div>
          </div>
        ) : null}
      </div>

      <div className="cbl-dash-card">
        <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
          <h2 className="cbl-dash-card-title">Processed Logs</h2>

          <div className="d-flex flex-wrap align-items-center gap-2">
            <div className="cbl-log-filter-search">
              <Search size={14} className="cbl-log-filter-icon" />
              <input
                type="search"
                className="form-control form-control-sm ps-4"
                placeholder="Search filename..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(0);
                }}
                aria-label="Search processed logs by filename"
              />
            </div>

            <select
              className="form-select form-select-sm"
              style={{ width: 'auto' }}
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(0);
              }}
              aria-label="Filter by processing status"
            >
              <option value="ALL">All Statuses</option>
              <option value="Completed">Completed</option>
              <option value="Processing">Processing</option>
              <option value="Uploaded">Uploaded</option>
              <option value="Failed">Failed</option>
            </select>

            <select
              className="form-select form-select-sm"
              style={{ width: 'auto' }}
              value={sortOrder}
              onChange={(e) => {
                setSortOrder(e.target.value);
                setPage(0);
              }}
              aria-label="Sort processed logs"
            >
              <option value="newest">Newest First</option>
              <option value="oldest">Oldest First</option>
            </select>

            <button
              type="button"
              className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
              onClick={() => loadJobs()}
              disabled={loadingJobs}
            >
              <RefreshCw size={14} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {jobsError ? (
          <div className="alert alert-danger d-flex align-items-center justify-content-between rounded-3 mb-0">
            <span>{jobsError}</span>
            <button
              type="button"
              className="btn btn-sm btn-outline-danger"
              onClick={() => loadJobs()}
            >
              Retry
            </button>
          </div>
        ) : loadingJobs ? (
          <div className="cbl-dash-skeleton" style={{ height: '190px' }} />
        ) : jobs.length === 0 ? (
          <div className="text-center py-4 text-secondary">
            <p className="mb-1 fw-medium">No processed log files found.</p>
            <p className="small mb-0">
              Upload a `.log`, `.csv`, or `.txt` file above or load Sample Logs to run an analysis.
            </p>
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="cbl-dash-table">
                <thead>
                  <tr>
                    <th>File Name</th>
                    <th>Records</th>
                    <th>Source</th>
                    <th>Status</th>
                    <th>Processed At</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {jobs.map((job) => (
                    <tr
                      key={job.id}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setActiveJobId(job.id)}
                    >
                      <td className="fw-semibold">{job.dataset_name}</td>
                      <td>{Number(job.records_processed || 0).toLocaleString()}</td>
                      <td>{job.source_label || job.dataset_source}</td>
                      <td>
                        <span
                          className={`cbl-log-status-pill ${getStatusBadgeClass(
                            job.status_label
                          )}`}
                        >
                          {job.status_label || 'Completed'}
                        </span>
                      </td>
                      <td className="text-nowrap">
                        {formatProcessedAt(job.completed_at || job.created_at)}
                      </td>
                      <td>
                        <div className="d-inline-flex align-items-center gap-3">
                          <button
                            type="button"
                            className="btn btn-sm btn-link p-0 text-decoration-none fw-semibold"
                            onClick={(e) => {
                              e.stopPropagation();
                              setActiveJobId(job.id);
                            }}
                          >
                            View Details
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-link p-0 text-danger text-decoration-none d-inline-flex align-items-center gap-1 fw-semibold"
                            title="Remove log job"
                            aria-label={`Remove ${job.dataset_name}`}
                            disabled={deletingJobId === job.id}
                            onClick={(e) => handleDeleteJob(e, job)}
                          >
                            <Trash2 size={14} aria-hidden="true" />
                            <span>{deletingJobId === job.id ? 'Removing...' : 'Remove'}</span>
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
                Showing {jobs.length} of {totalJobs} job(s)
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

export default LogAnalysisPage;
