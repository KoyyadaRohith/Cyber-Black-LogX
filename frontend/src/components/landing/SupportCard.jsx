function SupportCard({ icon: Icon, title, description }) {
  return (
    <div className="cbl-card cbl-card-hover p-4 d-flex align-items-center gap-3">
      <div className="cbl-icon-box">
        <Icon size={22} strokeWidth={1.9} />
      </div>
      <div>
        <h3 className="cbl-card-title mb-1" style={{ fontSize: '1.08rem' }}>
          {title}
        </h3>
        <p className="small mb-0" style={{ color: 'var(--cbl-text-muted)' }}>
          {description}
        </p>
      </div>
    </div>
  );
}

export default SupportCard;
