import { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Mail } from 'lucide-react';
import AuthBrand from '../components/auth/AuthBrand';
import AuthButton from '../components/auth/AuthButton';
import AuthInput from '../components/auth/AuthInput';
import AuthLayout from '../components/auth/AuthLayout';
import { useAuth } from '../hooks/useAuth';

function ForgotPassword() {
  const { resetPasswordForEmail } = useAuth();
  const location = useLocation();
  const usernameNotice = Boolean(location.state?.usernameNotice);
  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [sent, setSent] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    if (!email.trim()) {
      setError('Please enter your email address.');
      return;
    }

    setSubmitting(true);
    try {
      await resetPasswordForEmail(email.trim());
      setSent(true);
    } catch (err) {
      setError(err?.message || 'Unable to send password reset email.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout>
      <AuthBrand />

      <div className="text-center mb-4">
        <h1 className="cbl-auth-title mb-2">Reset Password</h1>
        <p className="cbl-auth-subtitle mb-0 mx-auto" style={{ maxWidth: '34ch' }}>
          Enter your account email and we will send a Supabase recovery link.
        </p>
      </div>

      {usernameNotice && !error && !sent && (
        <div className="alert alert-info py-2 small mb-3" role="note">
          Password recovery requires your registered email address. For security, we cannot look up or reveal an account email from a username.
        </div>
      )}
      {error && (
        <div className="alert alert-danger py-2 small mb-3" role="alert">
          {error}
        </div>
      )}
      {sent && (
        <div className="alert alert-success py-2 small mb-3" role="status">
          If an account exists for that email, a password reset link has been sent.
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <AuthInput
          id="forgot-email"
          label="Email Address"
          type="email"
          icon={Mail}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Email Address"
          autoComplete="email"
          required
        />

        <AuthButton loading={submitting} loadingText="Sending...">
          Send Reset Link
        </AuthButton>
      </form>

      <p className="text-center small mt-4 mb-0" style={{ color: 'var(--cbl-navy-secondary)' }}>
        Remember your password?{' '}
        <Link to="/login" className="cbl-auth-link">
          Back to Sign In
        </Link>
      </p>
    </AuthLayout>
  );
}

export default ForgotPassword;
