import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Gauge,
  ShieldAlert,
} from 'lucide-react';
import { fetchRiskAssessmentDetailsApi } from '../../services/api';

function formatTimestamp(ts) {
  if (!ts) return '—';
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return String(ts);
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function getRiskBadgeClass(riskLevel) {
  const r = String(riskLevel || 'LOW').toUpperCase();
  if (r === 'CRITICAL') return 'is-critical';
  if (r === 'HIGH') return 'is-high';
  if (r === 'MEDIUM') return 'is-medium';
  return 'is-low';
}

function RiskAssessmentDetailsView({ assessmentId, onBack }) {
  const [assessment, setAssessment] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetchRiskAssessmentDetailsApi(assessmentId);
      setAssessment(res.assessment || null);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err?.message ||
          'Unable to load risk assessment details.'
      );
    } finally {
      setLoading(false);
    }
  }, [assessmentId]);

  useEffect(() => {
    loadDetails();
  }, [loadDetails]);

  return (
    <div className="cbl-risk-details">
      <div className="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-4">
        <div className="d-flex align-items-center gap-3">
          <button
            type="button"
            className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
            onClick={onBack}
          >
            <ArrowLeft size={15} />
            <span>Back to Risk Assessment</span>
          </button>
          <div>
            <h1 className="cbl-dash-welcome-title fs-4 mb-0">
              {assessment?.event || 'Risk Assessment Details'}
            </h1>
            <p className="cbl-dash-welcome-sub small">
              Detection ID: {assessment?.detection_id || assessmentId}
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
      ) : loading ? (
        <div className="cbl-dash-card">
          <div className="cbl-dash-skeleton" style={{ height: '240px' }} />
        </div>
      ) : assessment ? (
        <>
          <div className="row g-3 mb-4">
            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Risk Level</div>
                <div className="mt-2">
                  <span
                    className={`cbl-dash-severity-pill ${getRiskBadgeClass(
                      assessment.risk_level
                    )}`}
                  >
                    {assessment.risk_label} ({assessment.risk_level})
                  </span>
                </div>
              </div>
            </div>

            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">
                  Model Suspicion Score
                </div>
                <div className="fw-bold fs-5 mt-1">
                  {assessment.risk_score} / 100
                </div>
              </div>
            </div>

            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Source IP</div>
                <div className="fw-bold mt-2">{assessment.source_ip || '—'}</div>
              </div>
            </div>

            <div className="col-6 col-md-3">
              <div className="cbl-dash-card h-100 py-3">
                <div className="small text-secondary fw-semibold">Assessed At</div>
                <div className="small fw-semibold mt-2">
                  {formatTimestamp(assessment.assessed_at)}
                </div>
              </div>
            </div>
          </div>

          <div className="cbl-dash-card mb-4">
            <div className="d-flex align-items-center gap-2 mb-2">
              <Gauge size={18} className="text-primary" />
              <h2 className="cbl-dash-card-title">
                Risk Rationale &amp; Investigation Priority
              </h2>
            </div>
            <p className="mb-2 small">{assessment.risk_explanation}</p>
            <div className="p-3 rounded-3 bg-light border small">
              <div className="fw-bold text-dark d-flex align-items-center gap-2 mb-1">
                <CheckCircle2 size={15} className="text-primary" />
                <span>Recommended Investigation Priority</span>
              </div>
              <div className="text-secondary">{assessment.recommended_priority}</div>
            </div>
          </div>

          <div className="row g-3">
            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <div className="d-flex align-items-center gap-2 mb-3">
                  <ShieldAlert size={18} className="text-primary" />
                  <h2 className="cbl-dash-card-title">Risk Factors</h2>
                </div>
                {Array.isArray(assessment.risk_factors) &&
                assessment.risk_factors.length > 0 ? (
                  <ul className="list-unstyled mb-0 d-flex flex-column gap-2 small">
                    {assessment.risk_factors.map((rf, idx) => (
                      <li
                        key={`${rf.factor}-${idx}`}
                        className="p-2 rounded-3 bg-light border"
                      >
                        <div className="fw-semibold">
                          {rf.factor}
                          {rf.value !== null && rf.value !== undefined ? (
                            <span className="text-primary ms-1">
                              ({String(rf.value)})
                            </span>
                          ) : null}
                        </div>
                        <div className="text-secondary">{rf.reason}</div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-secondary small mb-0">
                    No elevated risk factors triggered; event remains within baseline telemetry.
                  </p>
                )}
              </div>
            </div>

            <div className="col-12 col-lg-6">
              <div className="cbl-dash-card h-100">
                <h2 className="cbl-dash-card-title mb-3">
                  Event &amp; Evidence Metadata
                </h2>
                <div className="row g-3 small">
                  {[
                    ['Detection ID', assessment.detection_id],
                    ['Detection Method', assessment.detection_method],
                    [
                      'Evidence Strength',
                      String(assessment.evidence_strength || '').replace(/_/g, ' '),
                    ],
                    ['Source Log File', assessment.source_log_file || 'Direct API Batch'],
                    ['Destination IP', assessment.destination_ip || '—'],
                    ['Isolation Forest Score', assessment.anomaly_score],
                    [
                      'Frequency Baseline Score',
                      assessment.frequency_baseline_score ?? '—',
                    ],
                    [
                      'Analyst Review Status',
                      String(assessment.analyst_status || 'PENDING_REVIEW').replace(
                        /_/g,
                        ' '
                      ),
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

export default RiskAssessmentDetailsView;
