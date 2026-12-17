import { BookOpen, CircleHelp, Mail } from 'lucide-react';
import RevealBlock from '../components/common/RevealBlock';
import AmbientBackground from '../components/landing/AmbientBackground';
import FAQAccordion from '../components/landing/FAQAccordion';
import SectionBadge from '../components/landing/SectionBadge';
import SupportCard from '../components/landing/SupportCard';

const SUPPORT_CARDS = [
  {
    icon: CircleHelp,
    title: 'FAQs',
    description: 'Quick answers to common questions.',
  },
  {
    icon: BookOpen,
    title: 'Documentation',
    description: 'Setup guides and usage docs.',
  },
  {
    icon: Mail,
    title: 'Contact Support',
    description: 'Get help from the project team.',
  },
];

const FAQS = [
  {
    question: 'What is Cyber Black LogX?',
    answer:
      'Cyber Black LogX is an intelligent security log analysis and incident recommendation platform built with Flask, React, Supabase, and scikit-learn Decision Tree and Random Forest models.',
  },
  {
    question: 'Who can use this platform?',
    answer:
      'SOC analysts, cybersecurity students, and security engineering teams who need structured log triage, anomaly scoring, risk prioritization, and guided incident response.',
  },
  {
    question: 'Which data can be analyzed?',
    answer:
      'The platform supports LANL-format authentication logs and compatible structured security log batches, processed through strict causal feature extraction.',
  },
  {
    question: 'Is it part of an academic project?',
    answer:
      'Yes. Cyber Black LogX is developed as a B.Tech CSE academic project titled "Intelligent Security Log Analysis and Incident Recommendation System Using Decision Tree and Random Forest."',
  },
  {
    question: 'Can it be extended in the future?',
    answer:
      'Yes. Its modular architecture separates ML inference, threat detection, risk assessment, recommendation rules, and Supabase persistence, making it straightforward to add new log parsers and detectors.',
  },
];

function SupportPage() {
  return (
    <section id="support" className="cbl-landing-section">
      <AmbientBackground variant="support" />

      <div className="container cbl-content-layer">
        <RevealBlock className="mb-5" style={{ maxWidth: '680px' }}>
          <SectionBadge className="mb-3">Support &amp; FAQ</SectionBadge>
          <h2 className="cbl-section-title mb-3">Get Help &amp; Find Answers</h2>
          <p className="cbl-lead mb-0">
            Need assistance? Check the FAQs or reach us for support.
          </p>
        </RevealBlock>

        <div className="row g-4 align-items-start">
          <div className="col-lg-4 d-flex flex-column gap-3">
            {SUPPORT_CARDS.map((card, idx) => (
              <RevealBlock key={card.title} delayMs={idx * 75}>
                <SupportCard
                  icon={card.icon}
                  title={card.title}
                  description={card.description}
                />
              </RevealBlock>
            ))}
          </div>

          <div className="col-lg-8">
            <RevealBlock delayMs={120}>
              <FAQAccordion items={FAQS} />
            </RevealBlock>
          </div>
        </div>

        <p
          className="text-center small mt-4 mb-0"
          style={{ color: 'var(--cbl-text-muted)' }}
        >
        </p>
      </div>
    </section>
  );
}

export default SupportPage;
