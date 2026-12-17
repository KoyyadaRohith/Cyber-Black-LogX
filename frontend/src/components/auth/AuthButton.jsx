import { ArrowRight } from 'lucide-react';

function AuthButton({ children, loading = false, loadingText = 'Please wait...' }) {
  return (
    <button type="submit" className="cbl-auth-submit-btn" disabled={loading}>
      <span>{loading ? loadingText : children}</span>
      {!loading && <ArrowRight size={18} strokeWidth={2.2} />}
    </button>
  );
}

export default AuthButton;
