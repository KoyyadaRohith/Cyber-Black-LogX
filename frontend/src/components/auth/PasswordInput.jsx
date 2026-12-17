import { useState } from 'react';
import { Eye, EyeOff, Lock } from 'lucide-react';

function PasswordInput({
  id,
  label,
  value,
  onChange,
  placeholder = 'Password',
  autoComplete = 'current-password',
  required = false,
}) {
  const [visible, setVisible] = useState(false);

  return (
    <div className="mb-3">
      <label htmlFor={id} className="visually-hidden">
        {label}
      </label>
      <div className="cbl-auth-input-wrap">
        <span className="cbl-auth-input-icon" aria-hidden="true">
          <Lock size={18} strokeWidth={1.9} />
        </span>
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          className="cbl-auth-input"
          value={value}
          onChange={onChange}
          placeholder={placeholder}
          autoComplete={autoComplete}
          required={required}
        />
        <button
          type="button"
          className="cbl-auth-eye-btn"
          aria-label={visible ? `Hide ${label}` : `Show ${label}`}
          onClick={() => setVisible((prev) => !prev)}
        >
          {visible ? <EyeOff size={18} strokeWidth={1.9} /> : <Eye size={18} strokeWidth={1.9} />}
        </button>
      </div>
    </div>
  );
}

export default PasswordInput;
