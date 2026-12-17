import { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { ArrowRight, PlayCircle, ShieldCheck, X } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../../hooks/useAuth';

function DemoModal({ open, onClose }) {
  const { isAuthenticated } = useAuth();

  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return createPortal(
    <div
      className="position-fixed top-0 start-0 w-100 h-100 d-flex align-items-center justify-content-center p-3"
      style={{ background: 'rgba(16, 18, 37, 0.56)', zIndex: 2000 }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="cbl-demo-title"
      onClick={onClose}
    >
      <div
        className="cbl-card p-4 p-md-5 w-100"
        style={{
          maxWidth: '640px',
          maxHeight: '90vh',
          overflowY: 'auto',
          background: '#ffffff',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="d-flex align-items-center justify-content-between mb-3">
          <span className="cbl-pill-label">
            <PlayCircle size={15} />
            Platform Workflow Preview
          </span>
          <button
            type="button"
            className="btn btn-sm btn-light border"
            aria-label="Close demo preview"
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </div>

        <h2 id="cbl-demo-title" className="h4 fw-bold mb-2">
          Cyber Black LogX — SOC Pipeline Walkthrough
        </h2>
        <p className="text-secondary small mb-4">
          Experience how Cyber Black LogX transforms raw authentication logs into
          prioritized alerts and evidence-backed incident recommendations.
        </p>

        <div className="row g-3 mb-4">
          {[
            {
              step: '01. Causal Feature Engineering',
              detail:
                'Validates LANL-format authentication records and computes strict < event_time behavioral features.',
            },
            {
              step: '02. Multi-Model ML Detection',
              detail:
                'Scores events with PU-Bagging Random Forest, Isolation Forest, and Frequency Baseline models.',
            },
            {
              step: '03. Risk & Recommendation Engine',
              detail:
                'Assigns LOW–CRITICAL risk tiers and generates actionable investigation and containment steps.',
            },
          ].map((item) => (
            <div key={item.step} className="col-12">
              <div
                className="p-3 rounded-3 border d-flex align-items-start gap-3"
                style={{ borderColor: 'var(--cbl-border)', background: '#f8f9ff' }}
              >
                <ShieldCheck size={18} style={{ color: 'var(--cbl-purple)', marginTop: 2 }} />
                <div>
                  <div className="fw-semibold small">{item.step}</div>
                  <div className="text-secondary small">{item.detail}</div>
                </div>
              </div>
            </div>
          ))}
        </div>

        <div className="d-flex flex-wrap justify-content-end gap-2">
          <button type="button" className="cbl-btn-outline cbl-btn-sm" onClick={onClose}>
            Close
          </button>
          <Link
            to={isAuthenticated ? '/profile' : '/register'}
            className="cbl-btn-primary cbl-btn-sm"
            onClick={onClose}
          >
            {isAuthenticated ? 'Open Profile' : 'Create Analyst Account'}
            <ArrowRight size={15} />
          </Link>
        </div>
      </div>
    </div>,
    document.body
  );
}

export default DemoModal;
