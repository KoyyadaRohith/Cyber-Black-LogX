import { Fragment, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  CloudUpload,
  PlayCircle,
  Settings,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import DemoModal from '../components/common/DemoModal';
import RevealBlock from '../components/common/RevealBlock';
import AmbientBackground from '../components/landing/AmbientBackground';
import SectionBadge from '../components/landing/SectionBadge';
import WorkflowCard from '../components/landing/WorkflowCard';

const STEPS = [
  {
    number: 1,
    icon: CloudUpload,
    title: '1. Ingest Logs',
    description: 'Upload or connect security logs from different sources.',
  },
  {
    number: 2,
    icon: Settings,
    title: '2. Analyze',
    description: 'Process logs and detect suspicious activities using ML.',
  },
  {
    number: 3,
    icon: ShieldCheck,
    title: '3. Assess & Recommend',
    description: 'Evaluate risk and get clear response recommendations.',
  },
  {
    number: 4,
    icon: Zap,
    title: '4. Respond',
    description: 'Track, manage and resolve incidents efficiently.',
  },
];

function HowItWorksPage() {
  const [demoOpen, setDemoOpen] = useState(false);

  return (
    <>
      <section id="how-it-works" className="cbl-landing-section">
        <AmbientBackground variant="workflow" />

        <div className="container cbl-content-layer">
          <RevealBlock className="mb-5" style={{ maxWidth: '720px' }}>
            <SectionBadge className="mb-3">How It Works</SectionBadge>
            <h2 className="cbl-section-title mb-3">
              From Log to Action in 4 Simple Steps
            </h2>
            <p className="cbl-lead mb-0">
              A straightforward workflow that turns security logs into actionable
              response.
            </p>
          </RevealBlock>

          <div className="d-flex flex-column flex-lg-row align-items-stretch justify-content-center gap-3 pt-3">
            {STEPS.map((step, index) => (
              <Fragment key={step.number}>
                <RevealBlock delayMs={index * 90} className="flex-fill d-flex">
                  <WorkflowCard
                    number={step.number}
                    icon={step.icon}
                    title={step.title}
                    description={step.description}
                  />
                </RevealBlock>

                {index < STEPS.length - 1 && (
                  <>
                    <div className="d-none d-lg-flex align-items-center justify-content-center px-1">
                      <ArrowRight size={22} className="cbl-step-arrow" />
                    </div>
                    <div className="d-flex d-lg-none align-items-center justify-content-center py-1">
                      <ArrowDown size={20} className="cbl-step-arrow-vertical" />
                    </div>
                  </>
                )}
              </Fragment>
            ))}
          </div>

          <RevealBlock delayMs={220} className="text-center mt-5">
            <button
              type="button"
              className="cbl-btn-primary"
              onClick={() => setDemoOpen(true)}
            >
              <PlayCircle size={18} />
              See It in Action
            </button>
          </RevealBlock>
        </div>
      </section>

      <DemoModal open={demoOpen} onClose={() => setDemoOpen(false)} />
    </>
  );
}

export default HowItWorksPage;
