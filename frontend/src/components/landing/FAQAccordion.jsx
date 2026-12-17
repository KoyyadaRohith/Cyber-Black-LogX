import { useState } from 'react';
import { ChevronDown } from 'lucide-react';

function FAQAccordion({ items, title = 'Frequently Asked Questions' }) {
  const [openIndex, setOpenIndex] = useState(0);

  const toggleFaq = (idx) => {
    setOpenIndex((prev) => (prev === idx ? -1 : idx));
  };

  return (
    <div className="cbl-card p-4 p-md-5">
      <h3 className="h4 fw-bold mb-3" style={{ color: 'var(--cbl-navy)' }}>
        {title}
      </h3>

      <div>
        {items.map((item, idx) => {
          const isOpen = openIndex === idx;
          return (
            <div key={item.question} className="cbl-faq-item">
              <button
                type="button"
                className="cbl-faq-trigger"
                aria-expanded={isOpen}
                onClick={() => toggleFaq(idx)}
              >
                <span>{item.question}</span>
                <ChevronDown
                  size={18}
                  className={`cbl-faq-chevron ${isOpen ? 'open' : ''}`}
                />
              </button>
              <div className={`cbl-faq-collapse ${isOpen ? 'open' : ''}`}>
                <div className="cbl-faq-collapse-inner">
                  <div
                    className="pb-3 small"
                    style={{ color: 'var(--cbl-text-muted)', lineHeight: 1.65 }}
                  >
                    {item.answer}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default FAQAccordion;
