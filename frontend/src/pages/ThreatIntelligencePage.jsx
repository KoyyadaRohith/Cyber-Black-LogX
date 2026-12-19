import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Eye,
  Globe,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import LogSetListTable from '../components/common/LogSetListTable';
import { useLogSet } from '../context/LogSetContext';
import { useSettings } from '../context/SettingsContext';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import { useLogSetOverview } from '../hooks/useLogSetOverview';
import {
  fetchThreatIntelDetailsApi,
  fetchThreatIntelHistoryApi,
  fetchThreatIntelSummaryApi,
  lookupThreatIntelIpApi,
  refreshThreatIntelLookupApi,
} from '../services/api';

function getVerdictBadgeClass(verdict) {
  const v = String(verdict || '').toUpperCase();
  if (v === 'HIGHLY SUSPICIOUS') return 'badge bg-danger';
  if (v === 'SUSPICIOUS') return 'badge bg-warning text-dark';
  if (v === 'LOW RISK INDICATORS') return 'badge bg-info text-dark';
  if (v === 'NO KNOWN MALICIOUS INDICATORS') return 'badge bg-success';
  return 'badge bg-secondary';
}

function getStatusBadgeClass(status) {
  const s = String(status || '').toUpperCase();
  if (s === 'COMPLETED') return 'badge bg-success-subtle text-success border border-success-subtle';
  if (s === 'PARTIAL') return 'badge bg-warning-subtle text-warning-emphasis border border-warning-subtle';
  if (s.startsWith('SKIPPED')) return 'badge bg-secondary-subtle text-secondary border border-secondary-subtle';
  if (s === 'FAILED' || s === 'RATE_LIMITED') return 'badge bg-danger-subtle text-danger border border-danger-subtle';
  return 'badge bg-light text-dark border';
}

function ThreatIntelligencePage() {
  const { formatDateTime } = useSettings();

  const [summary, setSummary] = useState(null);
  const [history, setHistory] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [selectedLookup, setSelectedLookup] = useState(null);

  const { settings } = useSettings();
  const { activeLogSetId } = useLogSet();
  const [inspectedLogSet, setInspectedLogSet] = useState(null);
  const [ipInput, setIpInput] = useState('');
  const [search, setSearch] = useState('');
  const debouncedSearch = useDebouncedValue(search, 280);
  const [verdictFilter, setVerdictFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [page, setPage] = useState(0);
  const pageSize = Number(settings?.application?.table_page_size || 25);
  const logSetList = useLogSetOverview({ pageSize, activeLogSetId });
  const scopedLogSetId = inspectedLogSet?.id || activeLogSetId || null;

  const [loadingOverview, setLoadingOverview] = useState(true);
  const [investigating, setInvestigating] = useState(false);
  const [refreshingId, setRefreshingId] = useState('');
  const [errorMessage, setErrorMessage] = useState('');
  const [formError, setFormError] = useState('');

  const loadSummary = useCallback(async () => {
    try {
      const sumRes = await fetchThreatIntelSummaryApi(scopedLogSetId);
      setSummary(sumRes);
    } catch {
      // History call surfaces backend connectivity errors
    }
  }, [scopedLogSetId]);

  const loadHistory = useCallback(async (signal) => {
    if (!inspectedLogSet?.id) {
      setLoadingOverview(false);
      return;
    }
    setLoadingOverview(true);
    setErrorMessage('');
    try {
      const histRes = await fetchThreatIntelHistoryApi(
        {
          search: debouncedSearch,
          verdict: verdictFilter,
          status: statusFilter,
          limit: pageSize,
          offset: page * pageSize,
          log_set_id: inspectedLogSet.id,
        },
        { signal }
      );
      setHistory(histRes?.lookups || []);
      setTotalCount(histRes?.count ?? 0);
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
      setErrorMessage(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to load Threat Intelligence data.'
      );
    } finally {
      setLoadingOverview(false);
    }
  }, [debouncedSearch, verdictFilter, statusFilter, page, pageSize, inspectedLogSet?.id]);

  const loadData = useCallback(async () => {
    await Promise.all([loadSummary(), loadHistory()]);
  }, [loadSummary, loadHistory]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  useEffect(() => {
    const controller = new AbortController();
    loadHistory(controller.signal);
    return () => controller.abort();
  }, [loadHistory]);

  const handleInvestigate = async (e) => {
    e.preventDefault();
    const trimmed = ipInput.trim();
    if (!trimmed) {
      setFormError('Please enter an IPv4 or IPv6 address to investigate.');
      return;
    }
    setFormError('');
    setErrorMessage('');
    setInvestigating(true);
    try {
      const res = await lookupThreatIntelIpApi(trimmed, 'manual');
      if (res?.lookup) {
        setSelectedLookup(res.lookup);
      }
      await loadData();
    } catch (err) {
      setFormError(
        err?.response?.data?.message ||
          err?.message ||
          'Unable to investigate this IP address.'
      );
    } finally {
      setInvestigating(false);
    }
  };

  const handleViewDetails = async (lookupId) => {
    setErrorMessage('');
    try {
      const res = await fetchThreatIntelDetailsApi(lookupId);
      if (res?.lookup) {
        setSelectedLookup(res.lookup);
      }
    } catch (err) {
      setErrorMessage(
        err?.response?.data?.message || err?.message || 'Unable to load lookup details.'
      );
    }
  };

  const handleRefreshLookup = async (lookupId) => {
    setRefreshingId(lookupId);
    setFormError('');
    setErrorMessage('');
    try {
      const res = await refreshThreatIntelLookupApi(lookupId);
      if (res?.lookup) {
        setSelectedLookup(res.lookup);
      }
      await loadData();
    } catch (err) {
      setFormError(
        err?.response?.data?.message ||
          err?.message ||
          'Unable to refresh lookup right now.'
      );
    } finally {
      setRefreshingId('');
    }
  };

  const vt = selectedLookup?.providers?.virustotal || {};
  const ab = selectedLookup?.providers?.abuseipdb || {};
  const combined = selectedLookup?.combined_assessment || {};

  return (
    <div className="cbl-dash-page">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-4">
        <div>
          <h1 className="h4 fw-bold mb-1">Threat Intelligence</h1>
          <p className="text-secondary small mb-0">
            Enrich suspicious public IP indicators using VirusTotal v3 and AbuseIPDB v2.
            Private, loopback, and reserved IPs are never sent externally.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2"
          onClick={loadData}
          disabled={loadingOverview}
        >
          <RefreshCw size={14} />
          Refresh
        </button>
      </div>

      {errorMessage ? (
        <div className="alert alert-danger d-flex justify-content-between align-items-center gap-2 py-2 px-3 small mb-4">
          <div className="d-flex align-items-center gap-2">
            <AlertCircle size={16} />
            <span>{errorMessage}</span>
          </div>
          <button type="button" className="btn btn-sm btn-outline-danger" onClick={loadData}>
            Retry
          </button>
        </div>
      ) : null}

      {/* Overview KPIs */}
      <div className="row g-3 mb-4">
        <div className="col-6 col-xl-3">
          <div className="cbl-dash-card h-100">
            <div className="small text-secondary mb-1">Total IP Lookups</div>
            <div className="h4 fw-bold mb-0">
              {summary ? Number(summary.total_lookups || 0).toLocaleString() : '—'}
            </div>
          </div>
        </div>
        <div className="col-6 col-xl-3">
          <div className="cbl-dash-card h-100">
            <div className="small text-secondary mb-1">Highly Suspicious</div>
            <div className="h4 fw-bold text-danger mb-0">
              {summary ? Number(summary.highly_suspicious_count || 0).toLocaleString() : '—'}
            </div>
          </div>
        </div>
        <div className="col-6 col-xl-3">
          <div className="cbl-dash-card h-100">
            <div className="small text-secondary mb-1">Suspicious Indicators</div>
            <div className="h4 fw-bold text-warning-emphasis mb-0">
              {summary ? Number(summary.suspicious_count || 0).toLocaleString() : '—'}
            </div>
          </div>
        </div>
        <div className="col-6 col-xl-3">
          <div className="cbl-dash-card h-100">
            <div className="small text-secondary mb-1">Provider Integrations</div>
            <div className="d-flex flex-wrap gap-2 mt-1">
              <span
                className={`badge ${
                  !summary
                    ? 'bg-secondary'
                    : summary.providers?.virustotal_configured
                      ? 'bg-success'
                      : 'bg-secondary'
                }`}
              >
                VirusTotal{' '}
                {!summary
                  ? 'Unavailable'
                  : summary.providers?.virustotal_configured
                    ? 'Ready'
                    : 'Not Configured'}
              </span>
              <span
                className={`badge ${
                  !summary
                    ? 'bg-secondary'
                    : summary.providers?.abuseipdb_configured
                      ? 'bg-success'
                      : 'bg-secondary'
                }`}
              >
                AbuseIPDB{' '}
                {!summary
                  ? 'Unavailable'
                  : summary.providers?.abuseipdb_configured
                    ? 'Ready'
                    : 'Not Configured'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Manual Investigation Form */}
      <div className="cbl-dash-card mb-4">
        <h2 className="h6 fw-bold mb-2 d-flex align-items-center gap-2">
          <Globe size={17} className="text-primary" />
          Manual IP Reputation Investigation
        </h2>
        <p className="text-secondary small mb-3">
          Enter a public IPv4 or IPv6 address to query VirusTotal and AbuseIPDB (cached results are
          reused until expiry).
        </p>

        <form onSubmit={handleInvestigate} className="row g-2 align-items-center">
          <div className="col-12 col-md-8 col-lg-6">
            <input
              type="text"
              className="form-control"
              placeholder="e.g. 8.8.8.8 or 2001:4860:4860::8888"
              value={ipInput}
              onChange={(e) => {
                setIpInput(e.target.value);
                setFormError('');
              }}
              aria-label="IP address to investigate"
            />
          </div>
          <div className="col-12 col-md-auto">
            <button
              type="submit"
              className="btn btn-primary d-inline-flex align-items-center gap-2"
              disabled={investigating}
            >
              <Search size={15} />
              {investigating ? 'Investigating...' : 'Investigate'}
            </button>
          </div>
        </form>

        {formError ? (
          <div className="alert alert-warning py-2 px-3 small mt-3 mb-0">{formError}</div>
        ) : null}
      </div>

      {/* Selected Investigation Results */}
      {selectedLookup ? (
        <div className="cbl-dash-card mb-4">
          <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3 pb-2 border-bottom">
            <div className="d-flex flex-wrap align-items-center gap-2">
              <h2 className="h5 fw-bold mb-0">{selectedLookup.ip_address}</h2>
              <span className={getVerdictBadgeClass(combined.verdict)}>
                {combined.verdict || 'INSUFFICIENT DATA'}
              </span>
              <span className={getStatusBadgeClass(selectedLookup.lookup_status)}>
                {selectedLookup.lookup_status}
              </span>
              {selectedLookup.cached ? (
                <span className="badge bg-info-subtle text-info-emphasis">Cached</span>
              ) : null}
            </div>

            <div className="d-flex align-items-center gap-2">
              <span className="small text-secondary d-inline-flex align-items-center gap-1">
                <Clock size={14} />
                {formatDateTime(selectedLookup.queried_at)}
              </span>
              {selectedLookup.id ? (
                <button
                  type="button"
                  className="btn btn-outline-primary btn-sm d-inline-flex align-items-center gap-1"
                  onClick={() => handleRefreshLookup(selectedLookup.id)}
                  disabled={refreshingId === selectedLookup.id}
                >
                  <RefreshCw size={13} />
                  {refreshingId === selectedLookup.id ? 'Refreshing...' : 'Refresh'}
                </button>
              ) : null}
            </div>
          </div>

          <div className="row g-3 mb-3">
            {/* VirusTotal Card */}
            <div className="col-12 col-lg-6">
              <div className="p-3 rounded-3 border h-100">
                <div className="d-flex justify-content-between align-items-center mb-2">
                  <span className="fw-bold d-inline-flex align-items-center gap-2">
                    <ShieldAlert size={16} className="text-primary" />
                    VirusTotal v3
                  </span>
                  <span className={getStatusBadgeClass(vt.status)}>{vt.status || 'UNAVAILABLE'}</span>
                </div>
                {vt.error ? <div className="small text-danger mb-2">{vt.error}</div> : null}
                <div className="row g-2 small">
                  <div className="col-6">Malicious Engines: <strong>{vt.malicious ?? 'N/A'}</strong></div>
                  <div className="col-6">Suspicious Engines: <strong>{vt.suspicious ?? 'N/A'}</strong></div>
                  <div className="col-6">Harmless Engines: <strong>{vt.harmless ?? 'N/A'}</strong></div>
                  <div className="col-6">Reputation: <strong>{vt.reputation ?? 'N/A'}</strong></div>
                  <div className="col-6">Country: <strong>{vt.country || 'N/A'}</strong></div>
                  <div className="col-6">ASN: <strong>{vt.asn || 'N/A'}</strong></div>
                  <div className="col-12">AS Owner: <strong>{vt.as_owner || 'N/A'}</strong></div>
                </div>
              </div>
            </div>

            {/* AbuseIPDB Card */}
            <div className="col-12 col-lg-6">
              <div className="p-3 rounded-3 border h-100">
                <div className="d-flex justify-content-between align-items-center mb-2">
                  <span className="fw-bold d-inline-flex align-items-center gap-2">
                    <Shield size={16} className="text-primary" />
                    AbuseIPDB v2
                  </span>
                  <span className={getStatusBadgeClass(ab.status)}>{ab.status || 'UNAVAILABLE'}</span>
                </div>
                {ab.error ? <div className="small text-danger mb-2">{ab.error}</div> : null}
                <div className="row g-2 small">
                  <div className="col-6">
                    Confidence Score: <strong>{ab.abuse_confidence_score ?? 'N/A'}%</strong>
                  </div>
                  <div className="col-6">Total Reports: <strong>{ab.total_reports ?? 'N/A'}</strong></div>
                  <div className="col-6">Distinct Reporters: <strong>{ab.distinct_users ?? 'N/A'}</strong></div>
                  <div className="col-6">Country: <strong>{ab.country_code || 'N/A'}</strong></div>
                  <div className="col-6">ISP: <strong>{ab.isp || 'N/A'}</strong></div>
                  <div className="col-6">Domain: <strong>{ab.domain || 'N/A'}</strong></div>
                  <div className="col-12">Usage Type: <strong>{ab.usage_type || 'N/A'}</strong></div>
                </div>
              </div>
            </div>
          </div>

          {/* Combined Evidence & Limitations */}
          <div className="row g-3 small">
            <div className="col-12 col-md-6">
              <div className="fw-semibold mb-1 d-flex align-items-center gap-1">
                <CheckCircle2 size={14} className="text-success" />
                Combined Evidence
              </div>
              <ul className="mb-0 ps-3 text-secondary">
                {(combined.evidence || []).map((ev, i) => (
                  <li key={i}>{ev}</li>
                ))}
              </ul>
            </div>
            <div className="col-12 col-md-6">
              <div className="fw-semibold mb-1 d-flex align-items-center gap-1">
                <AlertTriangle size={14} className="text-warning" />
                Limitations & Context
              </div>
              <ul className="mb-0 ps-3 text-secondary">
                {(combined.limitations || []).map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
              {(selectedLookup.related_alert_ids?.length > 0 ||
                selectedLookup.related_incident_ids?.length > 0) ? (
                <div className="mt-2">
                  Linked:{' '}
                  {selectedLookup.related_alert_ids?.length > 0 ? (
                    <Link to="/threat-detection" className="me-2">
                      {selectedLookup.related_alert_ids.length} Alert(s)
                    </Link>
                  ) : null}
                  {selectedLookup.related_incident_ids?.length > 0 ? (
                    <Link to="/incidents">
                      {selectedLookup.related_incident_ids.length} Incident(s)
                    </Link>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      {/* Investigation History */}
      {!inspectedLogSet ? (
        <LogSetListTable
          title="Threat Intelligence Log Sets"
          columns={[
            { key: 'name', label: 'Log Set Name', className: 'fw-semibold' },
            {
              key: 'total_indicators',
              label: 'Total Indicators',
              render: (r) => Number(r.threat_intelligence?.total_indicators || 0).toLocaleString(),
            },
            {
              key: 'malicious',
              label: 'Malicious',
              render: (r) => (
                <span className="fw-semibold text-danger">
                  {Number(r.threat_intelligence?.malicious || 0).toLocaleString()}
                </span>
              ),
            },
            {
              key: 'suspicious',
              label: 'Suspicious',
              render: (r) => Number(r.threat_intelligence?.suspicious || 0).toLocaleString(),
            },
            {
              key: 'clean',
              label: 'Clean',
              render: (r) => Number(r.threat_intelligence?.clean || 0).toLocaleString(),
            },
            {
              key: 'sources',
              label: 'Sources',
              render: (r) => r.threat_intelligence?.sources || '—',
            },
            {
              key: 'last_checked',
              label: 'Last Checked',
              render: (r) =>
                r.threat_intelligence?.last_checked
                  ? formatDateTime(r.threat_intelligence.last_checked)
                  : '—',
            },
          ]}
          rows={logSetList.rows}
          total={logSetList.total}
          loading={logSetList.loading}
          error={logSetList.error}
          search={logSetList.search}
          onSearchChange={logSetList.setSearch}
          statusFilter={logSetList.statusFilter}
          statusOptions={[
            { value: 'ALL', label: 'All Statuses' },
            { value: 'COMPLETED', label: 'Completed' },
            { value: 'PROCESSING', label: 'Processing' },
          ]}
          onStatusChange={logSetList.setStatusFilter}
          sortOrder={logSetList.sortOrder}
          onSortChange={logSetList.setSortOrder}
          onRefresh={logSetList.refresh}
          page={logSetList.page}
          pageSize={pageSize}
          onPageChange={logSetList.setPage}
          onViewDetails={(row) => {
            setInspectedLogSet(row);
            setPage(0);
          }}
          emptyTitle="No Log Sets found for Threat Intelligence."
          emptySubtitle="Upload security logs in Log Analysis to enrich indicators for a Log Set."
        />
      ) : (
      <div className="cbl-dash-card">
        <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3 pb-2 border-bottom">
          <div className="d-flex align-items-center gap-2">
            <button
              type="button"
              className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
              onClick={() => {
                setInspectedLogSet(null);
                setPage(0);
              }}
            >
              <ArrowLeft size={14} />
              <span>Back to Log Sets</span>
            </button>
            <h2 className="h6 fw-bold mb-0">{inspectedLogSet.name} — Indicators ({totalCount})</h2>
          </div>
          <div className="d-flex flex-wrap gap-2">
            <input
              type="search"
              className="form-control form-control-sm"
              style={{ width: 200 }}
              placeholder="Filter IP or verdict..."
              value={search}
              onChange={(e) => {
                setPage(0);
                setSearch(e.target.value);
              }}
            />
            <select
              className="form-select form-select-sm"
              style={{ width: 190 }}
              value={verdictFilter}
              onChange={(e) => {
                setPage(0);
                setVerdictFilter(e.target.value);
              }}
            >
              <option value="ALL">All Verdicts</option>
              <option value="HIGHLY SUSPICIOUS">Highly Suspicious</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="LOW RISK INDICATORS">Low Risk Indicators</option>
              <option value="NO KNOWN MALICIOUS INDICATORS">No Known Malicious</option>
              <option value="PARTIAL INTELLIGENCE">Partial Intelligence</option>
              <option value="INSUFFICIENT DATA">Insufficient Data</option>
            </select>
            <select
              className="form-select form-select-sm"
              style={{ width: 160 }}
              value={statusFilter}
              onChange={(e) => {
                setPage(0);
                setStatusFilter(e.target.value);
              }}
            >
              <option value="ALL">All Statuses</option>
              <option value="COMPLETED">Completed</option>
              <option value="PARTIAL">Partial</option>
              <option value="SKIPPED_PRIVATE_IP">Skipped Private IP</option>
              <option value="SKIPPED_RESERVED_IP">Skipped Reserved IP</option>
              <option value="SKIPPED_QUOTA">Skipped Quota</option>
              <option value="FAILED">Failed</option>
            </select>
          </div>
        </div>

        {loadingOverview ? (
          <div className="cbl-dash-skeleton" style={{ height: '160px' }} />
        ) : history.length === 0 ? (
          <div className="text-secondary small py-4 text-center">
            No Threat Intelligence lookups recorded yet. Enter a public IP above to start an
            investigation.
          </div>
        ) : (
          <>
            <div className="table-responsive">
              <table className="table table-hover align-middle small mb-0 cbl-dash-table">
                <thead>
                  <tr>
                    <th>IP Address</th>
                    <th>Verdict</th>
                    <th>Status</th>
                    <th>Type</th>
                    <th>Queried At</th>
                    <th className="text-end">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((item) => (
                    <tr key={item.id}>
                      <td className="fw-semibold">{item.ip_address}</td>
                      <td>
                        <span className={getVerdictBadgeClass(item.combined_assessment?.verdict)}>
                          {item.combined_assessment?.verdict || 'INSUFFICIENT DATA'}
                        </span>
                      </td>
                      <td>
                        <span className={getStatusBadgeClass(item.lookup_status)}>
                          {item.lookup_status}
                        </span>
                      </td>
                      <td className="text-capitalize">{item.investigation_type}</td>
                      <td>{formatDateTime(item.queried_at)}</td>
                      <td className="text-end">
                        <button
                          type="button"
                          className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-1"
                          onClick={() => handleViewDetails(item.id)}
                        >
                          <Eye size={13} />
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {totalCount > pageSize ? (
              <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-3 pt-2 border-top small">
                <span className="text-secondary">
                  Page {page + 1} of {Math.max(1, Math.ceil(totalCount / pageSize))} ({totalCount}{' '}
                  total)
                </span>
                <div className="d-flex gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={page === 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={(page + 1) * pageSize >= totalCount}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            ) : null}
          </>
        )}
      </div>
      )}
    </div>
  );
}

export default ThreatIntelligencePage;
