function WorkflowCard({ number, icon: Icon, title, description }) {
  return (
    <div
      className="cbl-card cbl-card-hover cbl-step-card p-4 text-center w-100 d-flex flex-column align-items-center"
      style={{ minWidth: '0' }}
    >
      <span className="cbl-step-number">{number}</span>
      <div className="cbl-icon-box mb-3 mt-1">
        <Icon size={23} strokeWidth={1.9} />
      </div>
      <h3 className="cbl-card-title mb-2" style={{ fontSize: '1.05rem' }}>
        {title}
      </h3>
      <p className="small mb-0" style={{ color: 'var(--cbl-text-muted)' }}>
        {description}
      </p>
    </div>
  );
}

export default WorkflowCard;
