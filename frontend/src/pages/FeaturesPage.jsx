import {
  CalendarCheck,
  ChartNoAxesColumn,
  Crosshair,
  FileText,
  Layers,
  PieChart,
} from 'lucide-react';
import RevealBlock from '../components/common/RevealBlock';
import AmbientBackground from '../components/landing/AmbientBackground';
import FeatureCard from '../components/landing/FeatureCard';
import SectionBadge from '../components/landing/SectionBadge';

const FEATURES = [
  {
    icon: FileText,
    title: 'Log Analysis',
    description: 'Ingest, parse and analyze security logs.',
  },
  {
    icon: Crosshair,
    title: 'Threat Detection',
    description: 'Identify suspicious activity using machine learning.',
  },
  {
    icon: ChartNoAxesColumn,
    title: 'Risk Assessment',
    description: 'Evaluate and prioritize security risks.',
  },
  {
    icon: Layers,
    title: 'Security Recommendations',
    description: 'Get actionable and practical response steps.',
  },
  {
    icon: CalendarCheck,
    title: 'Incident Management',
    description: 'Track, update and resolve security incidents.',
  },
  {
    icon: PieChart,
    title: 'Reports & Insights',
    description: 'Generate clear and shareable reports.',
  },
];

function FeaturesPage() {
  return (
    <section id="features" className="cbl-landing-section">
      <AmbientBackground variant="features" />

      <div className="container cbl-content-layer">
        <RevealBlock className="mb-5" style={{ maxWidth: '720px' }}>
          <SectionBadge className="mb-3">Key Features</SectionBadge>
          <h2 className="cbl-section-title mb-3">
            Everything You Need for Threat Detection &amp; Response
          </h2>
          <p className="cbl-lead mb-0">
            A complete, modular system designed for practical SOC operations.
          </p>
        </RevealBlock>

        <div className="row row-cols-1 row-cols-md-2 row-cols-lg-3 g-4">
          {FEATURES.map((feature, idx) => (
            <div key={feature.title} className="col">
              <RevealBlock delayMs={idx * 65} className="h-100">
                <FeatureCard
                  icon={feature.icon}
                  title={feature.title}
                  description={feature.description}
                />
              </RevealBlock>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

export default FeaturesPage;
