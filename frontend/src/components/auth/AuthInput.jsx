function AuthInput({
  id,
  label,
  type = 'text',
  value,
  onChange,
  placeholder,
  icon: Icon,
  autoComplete,
  required = false,
}) {
  return (
    <div className="mb-3">
      <label htmlFor={id} className="visually-hidden">
        {label}
      </label>
      <div className="cbl-auth-input-wrap">
        {Icon && (
          <span className="cbl-auth-input-icon" aria-hidden="true">
            <Icon size={18} strokeWidth={1.9} />
          </span>
        )}
        <input
          id={id}
          type={type}
          className="cbl-auth-input"
          value={value}
          onChange={onChange}
          placeholder={placeholder}
          autoComplete={autoComplete}
          required={required}
        />
      </div>
    </div>
  );
}

export default AuthInput;
