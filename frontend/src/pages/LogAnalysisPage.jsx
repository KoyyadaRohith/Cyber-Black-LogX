import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  FileSpreadsheet,
  FileText,
  Play,
  RefreshCw,
  Search,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react';
import LogJobDetailsView from '../components/logs/LogJobDetailsView';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import {
  createLogSetApi,
  deleteLogJobApi,
  fetchLogJobsApi,
  fetchSampleLogsApi,
  finalizeLogSetApi,
  runThreatDetectionApi,
  uploadLogFileApi,
} from '../services/api';

const ALLOWED_EXTENSIONS = ['.log', '.csv'];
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
  if (norm.includes('warning')) return 'is-medium';
  if (norm === 'failed' || norm.includes('partial')) return 'is-failed';
  if (norm === 'processing' || norm === 'queued') return 'is-processing';
  return 'is-uploaded';
}

function validateClientFile(file) {
  if (!file) return 'Please select a log file.';
  const lowerName = (file.name || '').toLowerCase();
  const hasValidExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  if (!hasValidExt) {
    return 'Unsupported file format. Please select a .log or .csv file.';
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
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [selectedFiles, setSelectedFiles] = useState([]);
  const [pendingLogSetId, setPendingLogSetId] = useState('');
  const [logSetName, setLogSetName] = useState('');
  const [logSetDescription, setLogSetDescription] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadStatusText, setUploadStatusText] = useState('');
  const [loadingSample, setLoadingSample] = useState(false);
  const [validationError, setValidationError] = useState('');
  const [uploadResult, setUploadResult] = useState(null);

  const { logSets, activeLogSetId, setActiveLogSetId, refreshLogSets } = useLogSet();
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
  const [activeJobId, setActiveJobId] = useState(() => searchParams.get('job_id') || null);
  const [deletingJobId, setDeletingJobId] = useState('');
  const [runningDetection, setRunningDetection] = useState(false);
  const [detectionFeedback, setDetectionFeedback] = useState(null);

  useEffect(() => {
    const paramJobId = searchParams.get('job_id');
    const paramLogSetId = searchParams.get('log_set_id');
    if (paramLogSetId && paramLogSetId !== activeLogSetId) {
      setActiveLogSetId(paramLogSetId);
    }
    if (paramJobId) {
      setActiveJobId(paramJobId);
      const next = new URLSearchParams(searchParams);
      next.delete('job_id');
      next.delete('log_set_id');
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, activeLogSetId, setActiveLogSetId, setSearchParams]);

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
          ...(activeLogSetId ? { log_set_id: activeLogSetId } : {}),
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
  }, [debouncedSearch, statusFilter, sortOrder, page, pageSize, activeLogSetId]);

  useEffect(() => {
    const controller = new AbortController();
    loadJobs(controller.signal);
    return () => controller.abort();
  }, [loadJobs]);

  useEffect(() => {
    const hasActiveJob = jobs.some((j) => {
      const s = String(j?.analysis_status || '').toUpperCase();
      return s === 'QUEUED' || s === 'RUNNING' || s === 'PROCESSING';
    });
    if (!hasActiveJob) return undefined;
    const timerId = setInterval(() => {
      loadJobs();
      refreshLogSets?.();
    }, 2500);
    return () => clearInterval(timerId);
  }, [jobs, loadJobs, refreshLogSets]);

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
      await refreshLogSets();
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

  const handleSelectFiles = (fileList) => {
    setUploadResult(null);
    const incoming = Array.from(fileList || []);
    if (!incoming.length) return;
    const valid = [];
    for (const file of incoming) {
      const errMsg = validateClientFile(file);
      if (errMsg) {
        setValidationError(`${file.name}: ${errMsg}`);
        return;
      }
      valid.push(file);
    }
    setValidationError('');
    setSelectedFiles((prev) => {
      const seen = new Set(prev.map((item) => item.id));
      const merged = [...prev];
      for (const f of valid) {
        const key = `${f.name}:${f.size}`;
        if (!seen.has(key)) {
          seen.add(key);
          merged.push({
            id: key,
            file: f,
            status: 'pending',
            error: '',
            result: null,
          });
        }
      }
      return merged;
    });
  };

  const handleFileInputChange = (e) => {
    if (e.target.files?.length) {
      handleSelectFiles(e.target.files);
    }
    e.target.value = '';
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (uploading) return;
    if (e.dataTransfer?.files?.length) {
      handleSelectFiles(e.dataTransfer.files);
    }
  };

  const handleUploadSubmit = async () => {
    const actionable = selectedFiles.filter((item) => item.status !== 'completed');
    if (!actionable.length || uploading) return;
    for (const item of actionable) {
      const errMsg = validateClientFile(item.file);
      if (errMsg) {
        setValidationError(`${item.file.name}: ${errMsg}`);
        return;
      }
    }

    setUploading(true);
    setUploadProgress(0);
    setUploadStatusText(pendingLogSetId ? 'Resuming Log Set upload...' : 'Creating Log Set...');
    setValidationError('');
    setUploadResult(null);

    try {
      let createdLogSetId = pendingLogSetId || null;
      const defaultSetName =
        selectedFiles.length === 1
          ? selectedFiles[0].file.name
          : `Log Set (${selectedFiles.length} files)`;
      if (!createdLogSetId) {
        try {
          const setRes = await createLogSetApi({
            name: logSetName.trim() || defaultSetName,
            description: logSetDescription.trim(),
            status: 'PROCESSING',
          });
          createdLogSetId = setRes?.log_set?.id || null;
          if (createdLogSetId) setPendingLogSetId(createdLogSetId);
        } catch {
          // Backward-compatible fallback if log_sets table is not yet migrated
          createdLogSetId = null;
        }
      }

      let lastResult = null;
      let failedCount = 0;
      const totalActionable = actionable.length;
      const updatedState = new Map(selectedFiles.map((item) => [item.id, item]));

      for (let i = 0; i < totalActionable; i += 1) {
        const entry = actionable[i];
        setUploadStatusText(`Uploading & analyzing file ${i + 1} of ${totalActionable}: ${entry.file.name}`);
        setSelectedFiles((prev) =>
          prev.map((it) => (it.id === entry.id ? { ...it, status: 'uploading', error: '' } : it))
        );

        try {
          const data = await uploadLogFileApi(
            entry.file,
            (evt) => {
              if (evt.total) {
                const fileFrac = evt.loaded / evt.total;
                const overall = Math.round(((i + fileFrac) / totalActionable) * 100);
                setUploadProgress(Math.min(99, overall));
              }
            },
            {
              logSetId: createdLogSetId,
              logSetName: logSetName.trim() || defaultSetName,
            }
          );
          lastResult = data;
          if (!createdLogSetId && data?.log_set_id) {
            createdLogSetId = data.log_set_id;
            setPendingLogSetId(createdLogSetId);
          }
          const completedEntry = { ...entry, status: 'completed', error: '', result: data };
          updatedState.set(entry.id, completedEntry);
          setSelectedFiles((prev) =>
            prev.map((it) => (it.id === entry.id ? completedEntry : it))
          );
        } catch (fileErr) {
          failedCount += 1;
          const msg =
            fileErr?.response?.data?.detail ||
            fileErr?.message ||
            'File upload and processing failed.';
          const failedEntry = { ...entry, status: 'failed', error: msg };
          updatedState.set(entry.id, failedEntry);
          setSelectedFiles((prev) =>
            prev.map((it) => (it.id === entry.id ? failedEntry : it))
          );
        }
      }

      const allItems = Array.from(updatedState.values());
      const completedItems = allItems.filter((it) => it.status === 'completed');
      const totalRecords = completedItems.reduce(
        (acc, it) => acc + Number(it.result?.summary?.parsed_records || 0),
        0
      );
      const totalFlagged = completedItems.reduce(
        (acc, it) => acc + Number(it.result?.summary?.flagged_records || 0),
        0
      );

      if (failedCount > 0) {
        if (createdLogSetId && completedItems.length > 0) {
          await refreshLogSets();
          await loadJobs();
        }
        const firstErr = allItems.find((it) => it.status === 'failed')?.error;
        setValidationError(
          `${failedCount} file(s) failed to process.${firstErr ? ` (${firstErr})` : ''} Already-completed files are preserved — click "Retry Failed Files" to retry only the failed file(s).`
        );
        return;
      }

      if (createdLogSetId) {
        try {
          await finalizeLogSetApi(createdLogSetId);
        } catch {
          // Non-fatal if already finalized
        }
        await refreshLogSets();
      }

      setUploadProgress(100);
      setUploadStatusText('');
      setUploadResult({
        ...(lastResult || {}),
        batchSummary: {
          files_count: allItems.length,
          parsed_records: totalRecords,
          flagged_records: totalFlagged,
          log_set_id: createdLogSetId,
        },
      });
      setSelectedFiles([]);
      setPendingLogSetId('');
      setLogSetName('');
      setLogSetDescription('');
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
      setUploadStatusText('');
    }
  };

  const handleRunThreatDetection = async (target = {}) => {
    if (runningDetection) return;
    setRunningDetection(true);
    setValidationError('');
    try {
      const res = await runThreatDetectionApi({
        ...(target.logSetId ? { log_set_id: target.logSetId } : {}),
        ...(target.jobId ? { analysis_job_id: target.jobId } : {}),
        include_threat_intelligence: true,
      });
      await refreshLogSets();
      if (res?.status === 'NO_PROCESSED_LOGS') {
        setValidationError(
          res?.message || 'No processed logs available. Upload and process logs first.'
        );
        return;
      }
      const params = new URLSearchParams();
      if (target.logSetId) params.set('log_set_id', target.logSetId);
      if (target.logSetName) params.set('log_set_name', target.logSetName);
      const qs = params.toString();
      navigate(qs ? `/threat-detection?${qs}` : '/threat-detection');
    } catch (err) {
      setValidationError(
        err?.response?.data?.detail ||
          err?.message ||
          'Threat Detection run failed.'
      );
    } finally {
      setRunningDetection(false);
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
      handleSelectFiles([file]);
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
        </div>
      </div>

      <input
        ref={fileInputRef}
        type="file"
        multiple
        accept=".log,.csv,text/csv"
        className="d-none"
        onChange={handleFileInputChange}
        aria-label="Choose security log files"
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
            Supports: .log, .csv (Max 100 MB)
          </div>
        </div>

        {selectedFiles.length > 0 ? (
          <div className="mt-3 p-3 rounded-3 border bg-light-subtle">
            <div className="row g-2 mb-3">
              <div className="col-md-6">
                <label className="form-label small fw-semibold mb-1">Log Set Name</label>
                <input
                  type="text"
                  className="form-control form-control-sm"
                  placeholder={selectedFiles.length === 1 ? selectedFiles[0].file.name : `Log Set (${selectedFiles.length} files)`}
                  value={logSetName}
                  onChange={(e) => setLogSetName(e.target.value)}
                  disabled={uploading}
                />
              </div>
              <div className="col-md-6">
                <label className="form-label small fw-semibold mb-1">Investigation Notes (Optional)</label>
                <input
                  type="text"
                  className="form-control form-control-sm"
                  placeholder="e.g., Auth + Firewall logs for incident triage"
                  value={logSetDescription}
                  onChange={(e) => setLogSetDescription(e.target.value)}
                  disabled={uploading}
                />
              </div>
            </div>

            <div className="d-flex flex-column gap-2 mb-3">
              {selectedFiles.map((entry) => (
                <div key={entry.id} className="cbl-log-selected-bar">
                  <div className="d-flex align-items-center gap-2 min-w-0">
                    <FileText size={16} className="text-primary flex-shrink-0" />
                    <div className="text-truncate fw-semibold small">{entry.file.name}</div>
                    <span className="badge rounded-pill text-bg-light border text-secondary">
                      {formatBytes(entry.file.size)}
                    </span>
                    {entry.status === 'completed' ? (
                      <span className="badge rounded-pill text-bg-success">Completed</span>
                    ) : entry.status === 'uploading' ? (
                      <span className="badge rounded-pill text-bg-primary">Uploading...</span>
                    ) : entry.status === 'failed' ? (
                      <span className="badge rounded-pill text-bg-danger" title={entry.error}>
                        Failed
                      </span>
                    ) : (
                      <span className="badge rounded-pill text-bg-secondary">Pending</span>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                    onClick={() =>
                      setSelectedFiles((prev) => prev.filter((item) => item.id !== entry.id))
                    }
                    disabled={uploading || entry.status === 'completed'}
                    aria-label={`Remove ${entry.file.name}`}
                  >
                    <X size={14} />
                  </button>
                </div>
              ))}
            </div>

            <div className="d-flex justify-content-end gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                onClick={() => {
                  setSelectedFiles([]);
                  setPendingLogSetId('');
                }}
                disabled={uploading}
              >
                Clear All
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary cbl-log-upload-btn"
                onClick={handleUploadSubmit}
                disabled={uploading || selectedFiles.every((item) => item.status === 'completed')}
              >
                {uploading
                  ? 'Processing Log Set...'
                  : selectedFiles.some((item) => item.status === 'failed')
                    ? `Retry Failed Files (${selectedFiles.filter((item) => item.status !== 'completed').length})`
                    : `Analyze & Upload (${selectedFiles.length} ${selectedFiles.length === 1 ? 'file' : 'files'})`}
              </button>
            </div>
          </div>
        ) : null}

        {uploading ? (
          <div className="mt-3">
            <div className="d-flex justify-content-between small text-secondary mb-1">
              <span>
                {uploadStatusText ||
                  (uploadProgress < 100
                    ? 'Uploading log files...'
                    : 'Parsing records & running ML threat detection...')}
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
              <button
                type="button"
                className="btn btn-sm btn-outline-success d-inline-flex align-items-center gap-1"
                disabled={runningDetection}
                onClick={() =>
                  handleRunThreatDetection({
                    logSetId:
                      uploadResult.batchSummary?.log_set_id ||
                      uploadResult.job?.log_set_id ||
                      activeLogSetId,
                    logSetName:
                      uploadResult.log_set?.name ||
                      uploadResult.job?.dataset_name ||
                      '',
                    jobId: uploadResult.batchSummary?.files_count > 1 ? null : uploadResult.job?.id,
                  })
                }
              >
                <Play size={14} />
                <span>
                  {runningDetection
                    ? 'Running Detection & Intelligence...'
                    : 'Run Threat Detection & Intelligence'}
                </span>
              </button>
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
              Upload a `.log` or `.csv` file above or load Sample Logs to run an analysis.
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
