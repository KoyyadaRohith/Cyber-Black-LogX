import {
  CheckCircle2,
  Cpu,
  GraduationCap,
  Layers,
  Workflow,
} from 'lucide-react';
import securityShieldWebp from '../assets/about-security-shield.webp';
import RevealBlock from '../components/common/RevealBlock';
import AmbientBackground from '../components/landing/AmbientBackground';
import SectionBadge from '../components/landing/SectionBadge';

const CAPABILITIES = [
  'Analyze and process security logs.',
  'Detect suspicious and malicious activities.',
  'Assess risk and prioritize alerts.',
  'Recommend and support incident response.',
];

const INFO_STRIP = [
  { icon: Layers, title: '7+', subtitle: 'Core Modules' },
  { icon: Cpu, title: 'ML-Powered', subtitle: 'Detection' },
  { icon: Workflow, title: 'Real-world', subtitle: 'SOC Workflow' },
  { icon: GraduationCap, title: 'Academic &', subtitle: 'B.Tech CSE Project' },
];

function AboutPage() {
  return (
    <section id="about" className="cbl-landing-section">
      <AmbientBackground variant="about" />

      <div className="container cbl-content-layer">
        <div className="row align-items-center g-4 g-lg-5">
          <div className="col-lg-6">
            <RevealBlock>
              <SectionBadge className="mb-3">About the Platform</SectionBadge>

              <h2 className="cbl-section-title mb-3">
                Built for Modern Security Operations
              </h2>

              <p className="cbl-lead mb-4" style={{ maxWidth: '54ch' }}>
                Cyber Black LogX is a project focused on simplifying SOC
                operations using log analysis, machine learning and automated
                response support.
              </p>

              <ul className="list-unstyled d-flex flex-column gap-3 mb-0">
                {CAPABILITIES.map((text) => (
                  <li key={text} className="d-flex align-items-center gap-3">
                    <CheckCircle2
                      size={21}
                      style={{ color: 'var(--cbl-purple)', flexShrink: 0 }}
                    />
                    <span
                      className="fw-medium"
                      style={{ color: 'var(--cbl-navy)' }}
                    >
                      {text}
                    </span>
                  </li>
                ))}
              </ul>
            </RevealBlock>
          </div>

          <div className="col-lg-6">
            <div className="cbl-shield-visual-wrap">
              <div className="cbl-shield-glow" aria-hidden="true" />
              <div className="cbl-shield-glow-inner" aria-hidden="true" />
              <div className="cbl-shield-ring cbl-shield-ring--1" aria-hidden="true" />
              <div className="cbl-shield-ring cbl-shield-ring--2" aria-hidden="true" />
              <img
                src={securityShieldWebp}
                width={1024}
                height={935}
                loading="lazy"
                decoding="async"
                alt="Cyber Black LogX 3D glass security shield over three layered platforms"
                className="cbl-shield-img"
              />
            </div>
          </div>
        </div>

        <RevealBlock delayMs={160} className="mt-3 pt-1">
          <div className="row g-3 g-lg-4">
            {INFO_STRIP.map((item) => {
              const Icon = item.icon;
              return (
                <div key={item.title} className="col-12 col-sm-6 col-lg-3">
                  <div className="cbl-card cbl-card-hover p-3 p-lg-4 h-100 d-flex align-items-center gap-3">
                    <div className="cbl-icon-box">
                      <Icon size={20} strokeWidth={1.9} />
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
                </div>
              );
            })}
          </div>
        </RevealBlock>
      </div>
    </section>
  );
}

export default AboutPage;
