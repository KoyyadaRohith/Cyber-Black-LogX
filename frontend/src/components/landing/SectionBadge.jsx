function SectionBadge({ children, className = '' }) {
  return <div className={`cbl-pill-label ${className}`}>{children}</div>;
}

export default SectionBadge;
