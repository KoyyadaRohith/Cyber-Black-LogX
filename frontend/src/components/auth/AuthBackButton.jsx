import { Link } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';

/**
 * Renders a subtle back navigation link for authentication cards
 * that redirects directly to the landing page.
 */
function AuthBackButton({ to = '/', label = 'Back' }) {
  return (
    <div className="mb-2">
      <Link
        to={to}
        className="cbl-auth-back-btn text-decoration-none"
        aria-label={label}
      >
        <ArrowLeft size={16} aria-hidden="true" />
        <span>{label}</span>
      </Link>
    </div>
  );
}

export default AuthBackButton;
