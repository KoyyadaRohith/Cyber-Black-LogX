import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Layers,
  PlayCircle,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import heroLaptopWebp from '../assets/hero-laptop.webp';
import DemoModal from '../components/common/DemoModal';
import RevealBlock from '../components/common/RevealBlock';
import AmbientBackground from '../components/landing/AmbientBackground';
import SectionBadge from '../components/landing/SectionBadge';
import AboutPage from './AboutPage';
import FeaturesPage from './FeaturesPage';
import HowItWorksPage from './HowItWorksPage';
import SupportPage from './SupportPage';

const HIGHLIGHTS = [
  {
    icon: Activity,
    title: 'Analyze Logs',
    subtitle: 'from Multiple Sources',
  },
  {
    icon: ShieldAlert,
    title: 'Detect Threats',
    subtitle: 'with ML',
  },
  {
    icon: Layers,
    title: 'Respond Faster',
    subtitle: 'with Recommendations',
  },
];

function WaveDivider({ flip = false }) {
  return (
    <div className="cbl-wave-divider" aria-hidden="true">
      <svg
        viewBox="0 0 1440 72"
        preserveAspectRatio="none"
        style={flip ? { transform: 'scaleY(-1)' } : undefined}
      >
        <path
          fill="rgba(234, 231, 255, 0.58)"
          d="M0,36 C240,72 480,0 720,36 C960,72 1200,12 1440,42 L1440,72 L0,72 Z"
        />
      </svg>
    </div>
  );
}

function LandingPage({ initialSection = 'home' }) {
  const [demoOpen, setDemoOpen] = useState(false);

  useEffect(() => {
    if ('scrollRestoration' in window.history) {
      window.history.scrollRestoration = 'manual';
    }
    const hashId = window.location.hash ? window.location.hash.slice(1) : '';
    const targetId = hashId || (initialSection !== 'home' ? initialSection : '');
    if (!targetId) {
      window.scrollTo({ top: 0, behavior: 'auto' });
      return;
    }

    const el = document.getElementById(targetId);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [initialSection]);

  return (
    <>
      <section id="home" className="cbl-landing-section cbl-landing-section--hero">
        <AmbientBackground variant="hero" />

        <div className="container cbl-content-layer">
          <div className="row align-items-start g-4 g-lg-5">
            <div className="col-lg-6 pt-lg-3 pt-xl-4">
              <RevealBlock>
                <SectionBadge className="mb-3">
                  Security Operations Platform
                </SectionBadge>

                <h1 className="cbl-hero-title mb-3">
                  Cyber Black <span className="cbl-gradient-text">LogX</span>
                </h1>

                <p className="cbl-hero-lead mb-4" style={{ maxWidth: '48ch' }}>
                  An Intelligent Security Operations Platform for Log Analysis,
                  Threat Detection, Risk Assessment and Incident Response.
                </p>

                <div className="d-flex flex-wrap align-items-center gap-3">
                  <Link
                    to="/register"
                    className="cbl-btn-primary"
                  >
                    Get Started
                    <ArrowRight size={17} />
                  </Link>
                  <button
                    type="button"
                    className="cbl-btn-outline"
                    onClick={() => setDemoOpen(true)}
                  >
                    Watch Demo
                    <PlayCircle size={17} style={{ color: 'var(--cbl-purple)' }} />
                  </button>
                </div>
              </RevealBlock>
            </div>

            <div className="col-lg-6">
              <div className="cbl-hero-visual-wrap">
                <div className="cbl-hero-aurora" aria-hidden="true" />
                <div className="cbl-laptop-shadow" aria-hidden="true" />
                <img
                  src={heroLaptopWebp}
                  width={1024}
                  height={682}
                  decoding="async"
                  alt="Cyber Black LogX 3D laptop displaying the SOC Command Center dashboard"
                  className="cbl-hero-laptop-img"
                />
              </div>
            </div>
          </div>

          <div className="mt-3 pt-1">
            <div className="row g-3 g-lg-4">
              {HIGHLIGHTS.map((item, idx) => {
                const Icon = item.icon;
                return (
                  <div key={item.title} className="col-md-4">
                    <RevealBlock delayMs={120 + idx * 70} className="h-100">
                      <div className="cbl-card cbl-card-hover p-3 p-lg-4 h-100 d-flex align-items-center gap-3">
                        <div className="cbl-icon-box">
                          <Icon size={22} strokeWidth={1.9} />
                        </div>
                        <div>
                          <div className="fw-bold" style={{ color: 'var(--cbl-navy)' }}>
                            {item.title}
                          </div>
                          <div className="small" style={{ color: 'var(--cbl-text-muted)' }}>
                            {item.subtitle}
                          </div>
                        </div>
                      </div>
                    </RevealBlock>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      <WaveDivider />
      <div className="cbl-section-band cbl-section-band--tinted">
        <AboutPage />
      </div>
      <WaveDivider flip />

      <div className="cbl-section-band">
        <FeaturesPage />
      </div>

      <WaveDivider />
      <div className="cbl-section-band cbl-section-band--tinted">
        <HowItWorksPage />
      </div>
      <WaveDivider flip />

      <div className="cbl-section-band">
        <SupportPage />
      </div>

      <DemoModal open={demoOpen} onClose={() => setDemoOpen(false)} />
    </>
  );
}

export default LandingPage;
