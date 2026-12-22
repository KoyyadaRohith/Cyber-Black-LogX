import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import LogSetListTable from '../components/common/LogSetListTable';
import { useSettings } from '../context/SettingsContext';
import { useDebouncedValue } from '../hooks/useDebouncedValue';
import {
  fetchLogSetThreatIndicatorsApi,
  fetchThreatIntelLogSetsApi,
  fetchThreatIntelSummaryApi,
  lookupThreatIntelIpApi,
  refreshThreatIntelLookupApi,
} from '../services/api';

function formatVirusTotalSummary(lookup) {
  const vt = lookup?.providers?.virustotal;
  if (!vt || String(vt.status || '').toUpperCase() !== 'COMPLETED') {
    return 'N/A';
  }
  const pct = lookup?.vt_detection_pct;
  const ratio = lookup?.vt_detection_ratio;
  if (pct !== null && pct !== undefined && ratio) {
    return `${pct}% (${ratio})`;
  }
  if (pct !== null && pct !== undefined) {
    return `${pct}%`;
  }
  return 'N/A';
}

function formatAbuseConfidenceSummary(lookup) {
  const ab = lookup?.providers?.abuseipdb;
  if (!ab || String(ab.status || '').toUpperCase() !== 'COMPLETED') {
    return 'N/A';
  }
  const score =
    lookup?.ab_confidence_score !== null && lookup?.ab_confidence_score !== undefined
      ? lookup.ab_confidence_score
      : ab.abuse_confidence_score;
  if (typeof score === 'number') {
    return `${score}%`;
  }
  return 'N/A';
}

function getOverallVerdict(lookup) {
  if (!lookup) return 'Unknown';
  if (lookup.overall_verdict) return lookup.overall_verdict;
  const status = String(lookup.lookup_status || '').toUpperCase();
  if (
    status === 'SKIPPED_PRIVATE_IP' ||
    status === 'SKIPPED_RESERVED_IP' ||
    status === 'SKIPPED_QUOTA' ||
    status === 'FAILED' ||
    status === 'UNAVAILABLE'
  ) {
    return 'Unknown';
  }
  const raw = String(
    lookup.combined_assessment?.verdict || lookup.verdict || ''
  ).toUpperCase();
  if (raw === 'HIGHLY SUSPICIOUS') return 'Malicious';
  if (raw === 'SUSPICIOUS') return 'Suspicious';
  if (raw === 'LOW RISK INDICATORS' || raw === 'NO KNOWN MALICIOUS INDICATORS') {
    return 'Low Risk';
  }
  return 'Unknown';
}

function getOverallRiskLevel(lookup, verdict) {
  if (lookup?.overall_risk_level) return lookup.overall_risk_level;
  if (verdict === 'Malicious') return 'High';
  if (verdict === 'Suspicious') return 'Medium';
  if (verdict === 'Low Risk') return 'Low';
  return 'Unknown';
}

function getIpStatusLabel(ind) {
  const lookup = ind?.lookup;
  if (!lookup) {
    if (ind?.indicator_scope === 'INTERNAL') return 'Internal Network';
    if (ind?.indicator_scope === 'RESERVED') return 'Reserved/Test IP';
    return 'Pending';
  }
  const s = String(lookup.lookup_status || '').toUpperCase();
  if (s === 'COMPLETED') return 'Completed';
  if (s === 'PARTIAL') return 'Partial';
  if (s === 'SKIPPED_PRIVATE_IP') return 'Internal Network';
  if (s === 'SKIPPED_RESERVED_IP') return 'Reserved/Test IP';
  if (s === 'SKIPPED_QUOTA') return 'Deferred (Quota)';
  if (s === 'FAILED' || s === 'UNAVAILABLE') return 'Unavailable';
  return lookup.display_status || 'Pending';
}

function getIpStatusKey(ind) {
  if (!ind?.lookup) {
    if (ind?.indicator_scope === 'INTERNAL') return 'SKIPPED_PRIVATE_IP';
    if (ind?.indicator_scope === 'RESERVED') return 'SKIPPED_RESERVED_IP';
    return 'PENDING';
  }
  return String(ind.lookup.lookup_status || 'PENDING').toUpperCase();
}

function getLogSetStatusPillClass(status) {
  const s = String(status || '').toUpperCase();
  if (s === 'COMPLETED') return 'cbl-log-status-pill is-completed';
  if (s.includes('WARNING') || s === 'PARTIAL' || s === 'SKIPPED_QUOTA') {
    return 'cbl-log-status-pill is-medium';
  }
  if (s === 'FAILED' || s === 'UNAVAILABLE') return 'cbl-log-status-pill is-failed';
  if (s === 'PROCESSING' || s === 'PENDING') return 'cbl-log-status-pill is-processing';
  return 'cbl-log-status-pill is-uploaded';
}

function getSubtleVerdictPillClass(verdict) {
  if (verdict === 'Malicious') return 'cbl-td-status-pill is-suspicious';
  if (verdict === 'Suspicious') return 'cbl-dash-severity-pill is-medium';
  if (verdict === 'Low Risk') return 'cbl-log-status-pill is-completed';
  return 'cbl-log-status-pill is-uploaded';
}

function getVerdictBadgeClass(verdict) {
  if (verdict === 'Malicious') return 'badge bg-danger';
  if (verdict === 'Suspicious') return 'badge bg-warning text-dark';
  if (verdict === 'Low Risk') return 'badge bg-success';
  return 'badge bg-secondary';
}

function getProviderStatusBadgeClass(status) {
  const s = String(status || '').toUpperCase();
  if (s === 'COMPLETED') {
    return 'badge bg-success-subtle text-success border border-success-subtle';
  }
  if (s === 'PARTIAL' || s === 'SKIPPED_QUOTA' || s === 'PENDING' || s === 'PROCESSING') {
    return 'badge bg-warning-subtle text-warning-emphasis border border-warning-subtle';
  }
  if (s === 'FAILED' || s === 'RATE_LIMITED' || s === 'UNAVAILABLE') {
    return 'badge bg-danger-subtle text-danger border border-danger-subtle';
  }
  return 'badge bg-light text-secondary border';
}

function buildShortExplanation(indicator, lookup, verdict) {
  if (!lookup) {
    if (indicator?.indicator_scope === 'INTERNAL') {
      return 'Internal/private IP address excluded from external threat intelligence queries.';
    }
    if (indicator?.indicator_scope === 'RESERVED') {
      return 'Reserved/documentation IP address excluded from external threat intelligence queries.';
    }
    return 'No threat intelligence lookup has been completed for this IP address yet.';
  }
  const status = String(lookup.lookup_status || '').toUpperCase();
  if (status === 'SKIPPED_PRIVATE_IP') {
    return 'Private/internal network address; excluded from external public provider queries.';
  }
  if (status === 'SKIPPED_RESERVED_IP') {
    return 'Special-purpose reserved IP range; excluded from external public provider queries.';
  }
  if (status === 'SKIPPED_QUOTA') {
    return 'Deferred due to provider rate limits/quota; verdict remains Unknown until queried.';
  }
  if (verdict === 'Malicious') {
    return 'High-confidence malicious indicators reported by external threat intelligence providers.';
  }
  if (verdict === 'Suspicious') {
    return 'Suspicious activity or moderate abuse reports observed across external threat intelligence providers.';
  }
  if (verdict === 'Low Risk') {
    return 'No high-risk malicious detections reported by available external threat intelligence providers.';
  }
  return 'External provider data is unavailable or insufficient to establish a threat verdict.';
}

function ThreatIntelligencePage() {
  const { formatDateTime, settings } = useSettings();
  const [searchParams] = useSearchParams();
  const deepLinkLogSetId = searchParams.get('logSetId') || '';
  const deepLinkLogSetName = searchParams.get('logSetName') || '';
  const deepLinkIp = (searchParams.get('ip') || '').trim();
  const deepLinkSetAppliedRef = useRef('');
  const deepLinkIpAppliedRef = useRef('');
  const pageSize = Number(settings?.application?.table_page_size || 25);

  // Page 1: Log Sets state
  const [summary, setSummary] = useState(null);
  const [logSets, setLogSets] = useState([]);
  const [totalLogSets, setTotalLogSets] = useState(0);
  const [loadingLogSets, setLoadingLogSets] = useState(true);
  const [logSetsError, setLogSetsError] = useState('');
  const [lsSearch, setLsSearch] = useState('');
  const debouncedLsSearch = useDebouncedValue(lsSearch, 250);
  const [lsStatusFilter, setLsStatusFilter] = useState('ALL');
  const [lsSortOrder, setLsSortOrder] = useState('newest');
  const [lsPage, setLsPage] = useState(0);

  // Page 2: Selected Log Set -> Unique IPs state
  const [selectedLogSet, setSelectedLogSet] = useState(null);
  const [indicators, setIndicators] = useState([]);
  const [loadingIndicators, setLoadingIndicators] = useState(false);
  const [indicatorsError, setIndicatorsError] = useState('');
  const [ipSearch, setIpSearch] = useState('');
  const debouncedIpSearch = useDebouncedValue(ipSearch, 250);
  const [ipStatusFilter, setIpStatusFilter] = useState('ALL');
  const [verdictFilter, setVerdictFilter] = useState('ALL');
  const [ipSortOrder, setIpSortOrder] = useState('default');
  const [ipPage, setIpPage] = useState(0);

  // Page 3: Individual IP Details state
  const [selectedIpIndex, setSelectedIpIndex] = useState(null);
  const [queryingIp, setQueryingIp] = useState(false);
  const [refreshingId, setRefreshingId] = useState('');
  const [actionError, setActionError] = useState('');

  const loadLogSets = useCallback(
    async (signal) => {
      setLoadingLogSets(true);
      setLogSetsError('');
      try {
        const res = await fetchThreatIntelLogSetsApi(
          {
            search: debouncedLsSearch,
            status: lsStatusFilter,
            sort: lsSortOrder,
            limit: pageSize,
            offset: lsPage * pageSize,
          },
          { signal }
        );
        setLogSets(res?.log_sets || []);
        setTotalLogSets(Number(res?.total || 0));
      } catch (err) {
        if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') return;
        setLogSetsError(
          err?.response?.data?.message ||
            err?.message ||
            'Unable to load analysed Log Sets.'
        );
      } finally {
        setLoadingLogSets(false);
      }
    },
    [debouncedLsSearch, lsStatusFilter, lsSortOrder, pageSize, lsPage]
  );

  useEffect(() => {
    const controller = new AbortController();
    loadLogSets(controller.signal);
    return () => controller.abort();
  }, [loadLogSets]);

  useEffect(() => {
    fetchThreatIntelSummaryApi(selectedLogSet?.id || null)
      .then((res) => setSummary(res))
      .catch(() => {});
  }, [selectedLogSet?.id, indicators.length]);

  useEffect(() => {
    if (!deepLinkLogSetId) return;
    const key = `${deepLinkLogSetId}|${deepLinkIp}`;
    if (deepLinkSetAppliedRef.current === key) return;
    const match = logSets.find((ls) => String(ls.id) === String(deepLinkLogSetId));
    if (match) {
      deepLinkSetAppliedRef.current = key;
      setSelectedLogSet(match);
      setSelectedIpIndex(null);
    } else if (!loadingLogSets) {
      deepLinkSetAppliedRef.current = key;
      setSelectedLogSet({
        id: deepLinkLogSetId,
        name: deepLinkLogSetName || 'Log Set',
      });
      setSelectedIpIndex(null);
    }
  }, [deepLinkLogSetId, deepLinkLogSetName, deepLinkIp, logSets, loadingLogSets]);

  const loadIndicators = useCallback(async () => {
    if (!selectedLogSet?.id) {
      setIndicators([]);
      return;
    }
    setLoadingIndicators(true);
    setIndicatorsError('');
    try {
      const res = await fetchLogSetThreatIndicatorsApi(selectedLogSet.id);
      setIndicators(res?.indicators || []);
    } catch (err) {
      setIndicatorsError(
        err?.response?.data?.message ||
          err?.message ||
          'Unable to load IP intelligence for this Log Set.'
      );
    } finally {
      setLoadingIndicators(false);
    }
  }, [selectedLogSet?.id]);

  useEffect(() => {
    loadIndicators();
  }, [loadIndicators]);

  const filteredIndicators = useMemo(() => {
    const q = debouncedIpSearch.trim().toLowerCase();
    const list = indicators.filter((ind) => {
      const verdict = getOverallVerdict(ind.lookup);
      const statusKey = getIpStatusKey(ind);
      if (ipStatusFilter !== 'ALL' && statusKey !== ipStatusFilter) return false;
      if (verdictFilter !== 'ALL' && verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        String(ind.ip_address || '').toLowerCase().includes(q) ||
        verdict.toLowerCase().includes(q) ||
        getIpStatusLabel(ind).toLowerCase().includes(q)
      );
    });
    if (ipSortOrder === 'vt_desc') {
      return [...list].sort(
        (a, b) =>
          Number(b.lookup?.vt_detection_pct ?? -1) - Number(a.lookup?.vt_detection_pct ?? -1)
      );
    }
    if (ipSortOrder === 'ab_desc') {
      return [...list].sort(
        (a, b) =>
          Number(b.lookup?.ab_confidence_score ?? -1) -
          Number(a.lookup?.ab_confidence_score ?? -1)
      );
    }
    if (ipSortOrder === 'ip_asc') {
      return [...list].sort((a, b) =>
        String(a.ip_address || '').localeCompare(String(b.ip_address || ''))
      );
    }
    const verdictRank = {
      Malicious: 0,
      Suspicious: 1,
      'Low Risk': 2,
      Unknown: 3,
    };
    const scopeRank = (ind) => {
      const sk = getIpStatusKey(ind);
      if (sk === 'COMPLETED' || sk === 'PARTIAL') return 0;
      if (sk === 'SKIPPED_PRIVATE_IP' || sk === 'SKIPPED_RESERVED_IP') return 2;
      return 1;
    };
    return [...list].sort((a, b) => {
      const srDiff = scopeRank(a) - scopeRank(b);
      if (srDiff !== 0) return srDiff;
      const vrDiff =
        (verdictRank[getOverallVerdict(a.lookup)] ?? 3) -
        (verdictRank[getOverallVerdict(b.lookup)] ?? 3);
      if (vrDiff !== 0) return vrDiff;
      const abDiff =
        Number(b.lookup?.ab_confidence_score ?? -1) -
        Number(a.lookup?.ab_confidence_score ?? -1);
      if (abDiff !== 0) return abDiff;
      return String(a.ip_address || '').localeCompare(String(b.ip_address || ''));
    });
  }, [indicators, debouncedIpSearch, ipStatusFilter, verdictFilter, ipSortOrder]);

  const pagedIndicators = useMemo(
    () => filteredIndicators.slice(ipPage * pageSize, (ipPage + 1) * pageSize),
    [filteredIndicators, ipPage, pageSize]
  );
  const totalIpPages = Math.max(1, Math.ceil(filteredIndicators.length / pageSize));

  useEffect(() => {
    if (!deepLinkIp || !selectedLogSet || loadingIndicators) return;
    if (String(selectedLogSet.id) !== String(deepLinkLogSetId)) return;
    const key = `${deepLinkLogSetId}|${deepLinkIp}`;
    if (deepLinkIpAppliedRef.current === key) return;
    const idx = filteredIndicators.findIndex(
      (item) => String(item.ip_address || '').trim() === deepLinkIp
    );
    if (idx >= 0) {
      deepLinkIpAppliedRef.current = key;
      setSelectedIpIndex(idx);
    }
  }, [deepLinkIp, deepLinkLogSetId, selectedLogSet, loadingIndicators, filteredIndicators]);

  const selectedIndicator =
    selectedIpIndex !== null && filteredIndicators[selectedIpIndex]
      ? filteredIndicators[selectedIpIndex]
      : null;

  const selectedLookup = selectedIndicator?.lookup || null;
  const vt = selectedLookup?.providers?.virustotal || {};
  const ab = selectedLookup?.providers?.abuseipdb || {};
  const combined = selectedLookup?.combined_assessment || {};
  const overallVerdict = getOverallVerdict(selectedLookup);
  const overallRisk = getOverallRiskLevel(selectedLookup, overallVerdict);
  const vtSummaryText = formatVirusTotalSummary(selectedLookup);
  const abSummaryText = formatAbuseConfidenceSummary(selectedLookup);

  const indicatorStats = useMemo(() => {
    let malicious = 0;
    let suspicious = 0;
    let lowRisk = 0;
    let unknown = 0;
    for (const ind of indicators) {
      const v = getOverallVerdict(ind.lookup);
      if (v === 'Malicious') malicious += 1;
      else if (v === 'Suspicious') suspicious += 1;
      else if (v === 'Low Risk') lowRisk += 1;
      else unknown += 1;
    }
    return { total: indicators.length, malicious, suspicious, lowRisk, unknown };
  }, [indicators]);

  const totalUniqueIpsAcrossSets = useMemo(
    () => logSets.reduce((acc, ls) => acc + Number(ls.unique_ip_count || 0), 0),
    [logSets]
  );

  const handleInspectLogSet = (row) => {
    setSelectedLogSet(row);
    setSelectedIpIndex(null);
    setIpSearch('');
    setIpStatusFilter('ALL');
    setVerdictFilter('ALL');
    setIpSortOrder('default');
    setIpPage(0);
    setActionError('');
  };

  const handleViewIp = (ind) => {
    const idx = filteredIndicators.findIndex((item) => item.ip_address === ind.ip_address);
    setSelectedIpIndex(idx >= 0 ? idx : 0);
    setActionError('');
  };

  const handleMoveIp = (delta) => {
    if (selectedIpIndex === null) return;
    const nextIdx = selectedIpIndex + delta;
    if (nextIdx >= 0 && nextIdx < filteredIndicators.length) {
      setSelectedIpIndex(nextIdx);
      setActionError('');
    }
  };

  const handleQueryPublicIp = async () => {
    if (!selectedIndicator?.ip_address || queryingIp) return;
    setQueryingIp(true);
    setActionError('');
    try {
      await lookupThreatIntelIpApi(
        selectedIndicator.ip_address,
        'manual',
        selectedLogSet?.id || null
      );
      await loadIndicators();
    } catch (err) {
      setActionError(
        err?.response?.data?.message ||
          err?.message ||
          'Threat Intelligence lookup failed.'
      );
    } finally {
      setQueryingIp(false);
    }
  };

  const handleRefreshIp = async () => {
    if (!selectedLookup?.id || refreshingId) return;
    setRefreshingId(selectedLookup.id);
    setActionError('');
    try {
      await refreshThreatIntelLookupApi(selectedLookup.id);
      await loadIndicators();
    } catch (err) {
      setActionError(
        err?.response?.data?.message ||
          err?.message ||
          'Unable to refresh Threat Intelligence.'
      );
    } finally {
      setRefreshingId('');
    }
  };

  return (
    <div className="cbl-ti-page">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title mb-1">Threat Intelligence</h1>
          <p className="cbl-dash-welcome-sub mb-0">
            Inspect analysed Log Sets, review unique IP intelligence, and examine VirusTotal and
            AbuseIPDB evidence.
          </p>
        </div>
      </div>

      {/* Overview KPI Cards (shown on Page 1 & Page 2) */}
      {!selectedIndicator ? (
        !selectedLogSet ? (
          <div className="row g-3 mb-4">
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Analysed Log Sets</div>
                <div className="h4 fw-bold mb-0">{Number(totalLogSets || 0).toLocaleString()}</div>
              </div>
            </div>
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Unique IP Addresses</div>
                <div className="h4 fw-bold text-primary mb-0">
                  {totalUniqueIpsAcrossSets.toLocaleString()}
                </div>
              </div>
            </div>
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Malicious / Suspicious IPs</div>
                <div className="h4 fw-bold text-danger mb-0">
                  {summary
                    ? (
                        Number(summary.highly_suspicious_count || 0) +
                        Number(summary.suspicious_count || 0)
                      ).toLocaleString()
                    : '—'}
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
        ) : (
          <div className="row g-3 mb-4">
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Unique IP Addresses</div>
                <div className="h4 fw-bold mb-0">{indicatorStats.total.toLocaleString()}</div>
              </div>
            </div>
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Malicious IPs</div>
                <div className="h4 fw-bold text-danger mb-0">
                  {indicatorStats.malicious.toLocaleString()}
                </div>
              </div>
            </div>
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Low Risk IPs</div>
                <div className="h4 fw-bold text-success mb-0">
                  {indicatorStats.lowRisk.toLocaleString()}
                </div>
              </div>
            </div>
            <div className="col-6 col-xl-3">
              <div className="cbl-dash-card h-100">
                <div className="small text-secondary mb-1">Suspicious / Unknown</div>
                <div className="h4 fw-bold text-warning-emphasis mb-0">
                  {(indicatorStats.suspicious + indicatorStats.unknown).toLocaleString()}
                </div>
              </div>
            </div>
          </div>
        )
      ) : null}

      {/* Page 1: Log Sets Table */}
      {!selectedLogSet ? (
        <LogSetListTable
          title={`Analysed Log Sets (${totalLogSets})`}
          columns={[
            { key: 'name', label: 'Log Set Name', className: 'fw-semibold' },
            {
              key: 'total_logs',
              label: 'Total Logs',
              render: (r) => Number(r.total_logs || 0).toLocaleString(),
            },
            {
              key: 'malicious_ip_count',
              label: 'Malicious IPs',
              render: (r) => (
                <span className="fw-semibold text-danger">
                  {Number(r.malicious_ip_count ?? 0).toLocaleString()}
                </span>
              ),
            },
            {
              key: 'unique_ip_count',
              label: 'IP Addresses',
              render: (r) => Number(r.unique_ip_count || 0).toLocaleString(),
            },
            {
              key: 'status',
              label: 'Status',
              render: (r) => (
                <span className={getLogSetStatusPillClass(r.status)}>
                  {String(r.status || 'COMPLETED').toUpperCase() === 'COMPLETED_WITH_WARNINGS'
                    ? 'Completed with Warnings'
                    : 'Completed'}
                </span>
              ),
            },
          ]}
          rows={logSets}
          total={totalLogSets}
          loading={loadingLogSets}
          error={logSetsError}
          search={lsSearch}
          onSearchChange={(val) => {
            setLsSearch(val);
            setLsPage(0);
          }}
          statusFilter={lsStatusFilter}
          statusOptions={[
            { value: 'ALL', label: 'All Statuses' },
            { value: 'COMPLETED', label: 'Completed' },
            { value: 'COMPLETED_WITH_WARNINGS', label: 'Completed with Warnings' },
          ]}
          onStatusChange={(val) => {
            setLsStatusFilter(val);
            setLsPage(0);
          }}
          sortOrder={lsSortOrder}
          onSortChange={(val) => {
            setLsSortOrder(val);
            setLsPage(0);
          }}
          onRefresh={() => loadLogSets()}
          page={lsPage}
          pageSize={pageSize}
          onPageChange={setLsPage}
          onViewDetails={handleInspectLogSet}
          actionLabel="Inspect"
          emptyTitle="No analysed Log Sets found."
          emptySubtitle="Upload and complete log analysis in Log Analysis to inspect IP intelligence."
        />
      ) : selectedIndicator ? (
        /* Page 3: Individual IP – Detailed Intelligence View */
        <div className="d-flex flex-column gap-4">
          {/* Section C: Navigation */}
          <div className="d-flex flex-wrap justify-content-between align-items-center gap-2">
            <div className="d-flex flex-wrap align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                onClick={() => {
                  setSelectedIpIndex(null);
                  setActionError('');
                }}
              >
                <ArrowLeft size={14} />
                Back to {selectedLogSet.name}
              </button>
            </div>

            <div className="d-flex align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                disabled={selectedIpIndex <= 0}
                onClick={() => handleMoveIp(-1)}
              >
                <ChevronLeft size={14} />
                Previous IP
              </button>
              <span className="small text-secondary fw-semibold">
                IP {selectedIpIndex + 1} of {filteredIndicators.length}
              </span>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                disabled={selectedIpIndex >= filteredIndicators.length - 1}
                onClick={() => handleMoveIp(1)}
              >
                Next IP
                <ChevronRight size={14} />
              </button>
            </div>
          </div>

          {actionError ? (
            <div className="alert alert-danger d-flex align-items-center gap-2 rounded-3 mb-0 small">
              <AlertCircle size={16} />
              <span>{actionError}</span>
            </div>
          ) : null}

          {/* Section A: Full-Width Overall Threat Intelligence Result Card */}
          <div className="cbl-dash-card">
            <div className="d-flex flex-wrap justify-content-between align-items-start gap-3 pb-3 mb-3 border-bottom">
              <div>
                <div className="small text-secondary fw-semibold text-uppercase mb-1">
                  Overall Threat Intelligence Result
                </div>
                <div className="d-flex flex-wrap align-items-center gap-2">
                  <h2 className="h4 fw-bold mb-0">{selectedIndicator.ip_address}</h2>
                  <span className={getVerdictBadgeClass(overallVerdict)}>{overallVerdict}</span>
                  <span className="badge bg-light text-dark border">
                    Risk Level: {overallRisk}
                  </span>
                </div>
                <p className="text-secondary small mt-2 mb-0">
                  {buildShortExplanation(selectedIndicator, selectedLookup, overallVerdict)}
                </p>
              </div>

              <div className="d-flex flex-wrap align-items-center gap-2">
                {!selectedLookup && selectedIndicator.is_public ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={queryingIp}
                    onClick={handleQueryPublicIp}
                  >
                    {queryingIp ? 'Querying Providers...' : 'Query Providers'}
                  </button>
                ) : null}
                {selectedLookup?.id ? (
                  <button
                    type="button"
                    className="btn btn-outline-primary btn-sm d-inline-flex align-items-center gap-1"
                    disabled={refreshingId === selectedLookup.id}
                    onClick={handleRefreshIp}
                  >
                    <RefreshCw size={13} />
                    {refreshingId === selectedLookup.id ? 'Refreshing...' : 'Refresh'}
                  </button>
                ) : null}
              </div>
            </div>

            <div className="row g-3 mb-3">
              <div className="col-12 col-sm-6 col-md-4">
                <div className="p-3 rounded-3 bg-light border h-100">
                  <div className="small text-secondary fw-semibold">VirusTotal Detection</div>
                  <div className="h5 fw-bold mb-0 mt-1">{vtSummaryText}</div>
                </div>
              </div>
              <div className="col-12 col-sm-6 col-md-4">
                <div className="p-3 rounded-3 bg-light border h-100">
                  <div className="small text-secondary fw-semibold">AbuseIPDB Confidence</div>
                  <div className="h5 fw-bold mb-0 mt-1">{abSummaryText}</div>
                </div>
              </div>
              <div className="col-12 col-md-4">
                <div className="p-3 rounded-3 bg-light border h-100">
                  <div className="small text-secondary fw-semibold">Log Set Occurrences</div>
                  <div className="h5 fw-bold mb-0 mt-1">
                    {Number(selectedIndicator.occurrence_count || 0).toLocaleString()} event(s)
                  </div>
                </div>
              </div>
            </div>

            <div className="small">
              <div className="fw-semibold mb-1 d-flex align-items-center gap-1">
                <CheckCircle2 size={14} className="text-primary" />
                Supporting Evidence
              </div>
              {combined.evidence?.length ? (
                <ul className="mb-0 ps-3 text-secondary">
                  {combined.evidence.map((ev, i) => (
                    <li key={i}>{ev}</li>
                  ))}
                </ul>
              ) : (
                <div className="text-secondary">
                  {buildShortExplanation(selectedIndicator, selectedLookup, overallVerdict)}
                </div>
              )}
              {selectedLookup?.queried_at ? (
                <div className="text-secondary mt-2 d-flex align-items-center gap-1">
                  <Clock size={13} />
                  <span>Last Queried: {formatDateTime(selectedLookup.queried_at)}</span>
                </div>
              ) : null}
            </div>
          </div>

          {!selectedIndicator.is_public ? (
            <div className="cbl-dash-card">
              <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3 pb-2 border-bottom">
                <div>
                  <h3 className="h6 fw-bold mb-0">Internal Network Classification &amp; Activity Evidence</h3>
                  <div className="small text-secondary">
                    Associated Log Set: <span className="fw-semibold">{selectedLogSet?.name || '—'}</span>
                  </div>
                </div>
                <span className="badge bg-light text-dark border">
                  {selectedIndicator.validation_status || 'SKIPPED_PRIVATE_IP'}
                </span>
              </div>

              <div className="row g-3 mb-3 small">
                <div className="col-12 col-md-4">
                  <div className="p-3 rounded-3 bg-light border h-100">
                    <div className="text-secondary fw-semibold">IP Category</div>
                    <div className="fw-bold mt-1">
                      {selectedIndicator.category_label || 'PRIVATE / INTERNAL'}
                    </div>
                  </div>
                </div>
                <div className="col-12 col-md-4">
                  <div className="p-3 rounded-3 bg-light border h-100">
                    <div className="text-secondary fw-semibold">External Reputation</div>
                    <div className="fw-bold mt-1">NOT ASSESSED</div>
                    <div className="text-secondary mt-1">
                      Excluded from VirusTotal &amp; AbuseIPDB (N/A ≠ zero risk).
                    </div>
                  </div>
                </div>
                <div className="col-12 col-md-4">
                  <div className="p-3 rounded-3 bg-light border h-100">
                    <div className="text-secondary fw-semibold">Internal Activity Risk</div>
                    <div className="fw-bold mt-1">
                      {selectedIndicator.internal_activity?.internal_risk_level || 'NO OBSERVED ACTIVITY'}
                    </div>
                    <div className="text-secondary mt-1">
                      Derived strictly from persisted log &amp; detection alerts.
                    </div>
                  </div>
                </div>
              </div>

              {selectedIndicator.internal_activity ? (
                <>
                  <div className="row g-3 mb-3 small">
                    <div className="col-6 col-md-3">
                      <div className="text-secondary">Observed Events</div>
                      <div className="fw-bold">{selectedIndicator.internal_activity.total_events}</div>
                    </div>
                    <div className="col-6 col-md-3">
                      <div className="text-secondary">Failed / Blocked</div>
                      <div className="fw-bold">{selectedIndicator.internal_activity.failed_logins}</div>
                    </div>
                    <div className="col-6 col-md-3">
                      <div className="text-secondary">Suspicious Successes</div>
                      <div className="fw-bold">
                        {selectedIndicator.internal_activity.suspicious_successful_logins}
                      </div>
                    </div>
                    <div className="col-6 col-md-3">
                      <div className="text-secondary">Related Incidents</div>
                      <div className="fw-bold">
                        {selectedIndicator.internal_activity.related_incidents_count}
                      </div>
                    </div>
                  </div>

                  {selectedIndicator.internal_activity.findings?.length ? (
                    <div className="mb-3 small">
                      <div className="fw-semibold mb-1">Observed Internal Findings</div>
                      <ul className="mb-0 ps-3 text-secondary">
                        {selectedIndicator.internal_activity.findings.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    </div>
                  ) : null}

                  {selectedIndicator.internal_activity.related_alerts?.length ? (
                    <div className="table-responsive">
                      <table className="cbl-dash-table">
                        <thead>
                          <tr>
                            <th>Alert ID</th>
                            <th>Record ID</th>
                            <th>Risk Level</th>
                            <th>Status</th>
                            <th>Categories</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedIndicator.internal_activity.related_alerts.map((al) => (
                            <tr key={al.id || al.alert_id}>
                              <td className="text-nowrap fw-semibold">{al.alert_id}</td>
                              <td className="text-nowrap">{al.record_id || '—'}</td>
                              <td>
                                <span className="badge bg-light text-dark border">{al.risk_level}</span>
                              </td>
                              <td>{al.detection_status}</td>
                              <td>{(al.categories || []).join(', ') || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="text-secondary small mb-0">
                      No detection alerts reference this IP in {selectedLogSet?.name || 'this Log Set'}.
                    </p>
                  )}
                </>
              ) : (
                <p className="text-secondary small mb-0">
                  No internal activity records were found for this IP in {selectedLogSet?.name || 'this Log Set'}.
                </p>
              )}
            </div>
          ) : null}

          {/* Section B: Two Equal Side-by-Side Provider Cards */}
          <div className="row g-3">
            {/* Left Card – VirusTotal */}
            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex justify-content-between align-items-center mb-3 pb-2 border-bottom">
                  <div>
                    <div className="fw-bold d-inline-flex align-items-center gap-2">
                      <ShieldAlert size={17} className="text-primary" />
                      <span>VirusTotal</span>
                    </div>
                    <div className="small text-secondary">VirusTotal v3 IP Intelligence</div>
                  </div>
                  <span className={getProviderStatusBadgeClass(vt.status)}>
                    {vt.status || (selectedLookup ? 'UNAVAILABLE' : 'PENDING')}
                  </span>
                </div>

                {vt.error ? (
                  <div className="alert alert-warning py-2 px-3 small mb-3">{vt.error}</div>
                ) : null}

                <div className="row g-3 small">
                  <div className="col-6">
                    <div className="text-secondary">Malicious Detection %</div>
                    <div className="fw-bold">
                      {selectedLookup?.vt_detection_pct !== null &&
                      selectedLookup?.vt_detection_pct !== undefined
                        ? `${selectedLookup.vt_detection_pct}%`
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Detection Ratio</div>
                    <div className="fw-bold">
                      {selectedLookup?.vt_detection_ratio
                        ? `${selectedLookup.vt_detection_ratio} engines`
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Malicious Detections</div>
                    <div className="fw-semibold text-danger">
                      {vt.malicious !== null && vt.malicious !== undefined ? vt.malicious : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Harmless Detections</div>
                    <div className="fw-semibold text-success">
                      {vt.harmless !== null && vt.harmless !== undefined ? vt.harmless : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Undetected Results</div>
                    <div className="fw-semibold">
                      {vt.undetected !== null && vt.undetected !== undefined
                        ? vt.undetected
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Suspicious Detections</div>
                    <div className="fw-semibold">
                      {vt.suspicious !== null && vt.suspicious !== undefined
                        ? vt.suspicious
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Last Analysis Date</div>
                    <div className="fw-semibold">
                      {vt.last_analysis_date ? formatDateTime(vt.last_analysis_date) : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Reputation</div>
                    <div className="fw-semibold">
                      {vt.reputation !== null && vt.reputation !== undefined
                        ? vt.reputation
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Country</div>
                    <div className="fw-semibold">{vt.country || 'N/A'}</div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">ASN</div>
                    <div className="fw-semibold">{vt.asn || 'N/A'}</div>
                  </div>
                  <div className="col-12">
                    <div className="text-secondary">AS Owner / Network</div>
                    <div className="fw-semibold">
                      {[vt.as_owner, vt.network].filter(Boolean).join(' • ') || 'N/A'}
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Right Card – AbuseIPDB */}
            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex justify-content-between align-items-center mb-3 pb-2 border-bottom">
                  <div>
                    <div className="fw-bold d-inline-flex align-items-center gap-2">
                      <Shield size={17} className="text-primary" />
                      <span>AbuseIPDB</span>
                    </div>
                    <div className="small text-secondary">AbuseIPDB v2 IP Reputation</div>
                  </div>
                  <span className={getProviderStatusBadgeClass(ab.status)}>
                    {ab.status || (selectedLookup ? 'UNAVAILABLE' : 'PENDING')}
                  </span>
                </div>

                {ab.error ? (
                  <div className="alert alert-warning py-2 px-3 small mb-3">{ab.error}</div>
                ) : null}

                <div className="row g-3 small">
                  <div className="col-6">
                    <div className="text-secondary">Abuse Confidence Score</div>
                    <div className="fw-bold">{abSummaryText}</div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Total Reports</div>
                    <div className="fw-bold">
                      {ab.total_reports !== null && ab.total_reports !== undefined
                        ? ab.total_reports
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Country</div>
                    <div className="fw-semibold">{ab.country_code || 'N/A'}</div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">ISP</div>
                    <div className="fw-semibold">{ab.isp || 'N/A'}</div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Last Reported Date</div>
                    <div className="fw-semibold">
                      {ab.last_reported_at ? formatDateTime(ab.last_reported_at) : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Distinct Reporters</div>
                    <div className="fw-semibold">
                      {ab.distinct_users !== null && ab.distinct_users !== undefined
                        ? ab.distinct_users
                        : 'N/A'}
                    </div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Domain</div>
                    <div className="fw-semibold">{ab.domain || 'N/A'}</div>
                  </div>
                  <div className="col-6">
                    <div className="text-secondary">Whitelisted</div>
                    <div className="fw-semibold">
                      {ab.is_whitelisted === true
                        ? 'Yes'
                        : ab.is_whitelisted === false
                          ? 'No'
                          : 'N/A'}
                    </div>
                  </div>
                  <div className="col-12">
                    <div className="text-secondary">Usage Type</div>
                    <div className="fw-semibold">{ab.usage_type || 'N/A'}</div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* Page 2: Selected Log Set – IP Intelligence Table */
        <div className="cbl-dash-card">
          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
            <div className="d-flex flex-wrap align-items-center gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1"
                onClick={() => {
                  setSelectedLogSet(null);
                  setSelectedIpIndex(null);
                  setIpPage(0);
                }}
              >
                <ArrowLeft size={14} />
                Back to Log Sets
              </button>
              <h2 className="cbl-dash-card-title mb-0">{selectedLogSet.name}</h2>
              <span className="badge bg-light text-secondary border">
                {filteredIndicators.length} IP(s)
              </span>
            </div>
          </div>

          <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
            <div className="cbl-log-filter-search" style={{ minWidth: '220px' }}>
              <Search size={14} className="cbl-log-filter-icon" />
              <input
                type="search"
                className="form-control form-control-sm ps-4"
                placeholder="Search IP address..."
                value={ipSearch}
                onChange={(e) => {
                  setIpSearch(e.target.value);
                  setIpPage(0);
                }}
                aria-label="Search IP address"
              />
            </div>

            <div className="d-flex flex-wrap align-items-center gap-2">
              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={ipStatusFilter}
                onChange={(e) => {
                  setIpStatusFilter(e.target.value);
                  setIpPage(0);
                }}
                aria-label="Filter by lookup status"
              >
                <option value="ALL">All Statuses</option>
                <option value="COMPLETED">Completed</option>
                <option value="PARTIAL">Partial</option>
                <option value="SKIPPED_PRIVATE_IP">Internal Network</option>
                <option value="SKIPPED_RESERVED_IP">Reserved/Test IP</option>
                <option value="SKIPPED_QUOTA">Deferred (Quota)</option>
                <option value="FAILED">Unavailable</option>
                <option value="PENDING">Pending</option>
              </select>

              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={verdictFilter}
                onChange={(e) => {
                  setVerdictFilter(e.target.value);
                  setIpPage(0);
                }}
                aria-label="Filter by verdict"
              >
                <option value="ALL">All Verdicts</option>
                <option value="Malicious">Malicious</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Low Risk">Low Risk</option>
                <option value="Unknown">Unknown</option>
              </select>

              <select
                className="form-select form-select-sm"
                style={{ width: 'auto' }}
                value={ipSortOrder}
                onChange={(e) => {
                  setIpSortOrder(e.target.value);
                  setIpPage(0);
                }}
                aria-label="Sort IP addresses"
              >
                <option value="default">Default Order</option>
                <option value="vt_desc">Highest VirusTotal %</option>
                <option value="ab_desc">Highest AbuseIPDB %</option>
                <option value="ip_asc">IP Address (A-Z)</option>
              </select>
            </div>
          </div>

          {indicatorsError ? (
            <div className="alert alert-danger d-flex align-items-center justify-content-between rounded-3 mb-0">
              <span>{indicatorsError}</span>
              <button
                type="button"
                className="btn btn-sm btn-outline-danger"
                onClick={loadIndicators}
              >
                Retry
              </button>
            </div>
          ) : loadingIndicators ? (
            <div className="cbl-dash-skeleton" style={{ height: '220px' }} />
          ) : pagedIndicators.length === 0 ? (
            <div className="text-center py-4 text-secondary">
              <p className="mb-1 fw-medium">No unique IP addresses found.</p>
              <p className="small mb-0">
                No IP addresses matched the current Log Set or filter criteria.
              </p>
            </div>
          ) : (
            <>
              <div className="table-responsive">
                <table className="cbl-dash-table">
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>IP Category</th>
                      <th>Overall Verdict</th>
                      <th>Confidence</th>
                      <th>Lookup Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pagedIndicators.map((ind) => {
                      const verdict = getOverallVerdict(ind.lookup);
                      const statusLabel = getIpStatusLabel(ind);
                      const statusKey = getIpStatusKey(ind);
                      const isPublicIp = Boolean(ind.is_public);
                      const catLabel =
                        ind.category_label || (isPublicIp ? 'PUBLIC' : 'PRIVATE / INTERNAL');
                      const overallDisplay = isPublicIp
                        ? verdict
                        : ind.overall_classification ||
                          (ind.ip_category === 'PRIVATE_INTERNAL'
                            ? 'INTERNAL NETWORK'
                            : catLabel);
                      const confidenceDisplay = isPublicIp
                        ? ind.confidence || formatAbuseConfidenceSummary(ind.lookup)
                        : 'NOT ASSESSED';
                      return (
                        <tr
                          key={ind.ip_address}
                          style={{ cursor: 'pointer' }}
                          onClick={() => handleViewIp(ind)}
                        >
                          <td className="fw-semibold text-nowrap">{ind.ip_address}</td>
                          <td className="text-nowrap small">{catLabel}</td>
                          <td>
                            <span className={getSubtleVerdictPillClass(verdict)}>
                              {overallDisplay}
                            </span>
                          </td>
                          <td className="text-nowrap small">{confidenceDisplay}</td>
                          <td>
                            <span className={getLogSetStatusPillClass(statusKey)}>
                              {statusLabel}
                            </span>
                          </td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-link btn-sm p-0 text-primary fw-semibold text-decoration-none"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleViewIp(ind);
                              }}
                            >
                              View
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="d-flex align-items-center justify-content-between mt-3 pt-2 border-top">
                <span className="small text-secondary">
                  Showing {pagedIndicators.length} of {filteredIndicators.length} IP address(es)
                </span>
                <div className="d-flex align-items-center gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={ipPage === 0}
                    onClick={() => setIpPage((p) => Math.max(0, p - 1))}
                  >
                    Previous
                  </button>
                  <span className="small fw-semibold">
                    Page {ipPage + 1} of {totalIpPages}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={ipPage + 1 >= totalIpPages}
                    onClick={() => setIpPage((p) => p + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export default ThreatIntelligencePage;
