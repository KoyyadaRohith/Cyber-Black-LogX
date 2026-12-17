function FeatureCard({ icon: Icon, title, description }) {
  return (
    <div className="cbl-card cbl-card-hover p-4 h-100 text-center d-flex flex-column align-items-center">
      <div className="cbl-icon-box mb-3">
        <Icon size={23} strokeWidth={1.9} />
      </div>
      <h3 className="cbl-card-title mb-2">{title}</h3>
      <p className="small mb-0" style={{ color: 'var(--cbl-text-muted)', maxWidth: '28ch' }}>
        {description}
      </p>
    </div>
  );
}

export default FeatureCard;
