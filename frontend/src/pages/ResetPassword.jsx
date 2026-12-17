import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import AuthBrand from '../components/auth/AuthBrand';
import AuthButton from '../components/auth/AuthButton';
import AuthLayout from '../components/auth/AuthLayout';
import PasswordInput from '../components/auth/PasswordInput';
import { useAuth } from '../hooks/useAuth';

function ResetPassword() {
  const { updatePassword } = useAuth();
  const navigate = useNavigate();
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(false);
  const redirectTimerRef = useRef(null);

  useEffect(() => {
    return () => {
      if (redirectTimerRef.current) {
        clearTimeout(redirectTimerRef.current);
      }
    };
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    if (password.length < 8) {
      setError('New password must be at least 8 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      await updatePassword(password);
      setSuccess(true);
      redirectTimerRef.current = setTimeout(() => navigate('/login', { replace: true }), 1500);
    } catch (err) {
      setError(err?.message || 'Failed to update password.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout>
      <AuthBrand />

      <div className="text-center mb-4">
        <h1 className="cbl-auth-title mb-2">Set New Password</h1>
        <p className="cbl-auth-subtitle mb-0 mx-auto" style={{ maxWidth: '34ch' }}>
          Choose a strong new password for your Cyber Black LogX account.
        </p>
      </div>

      {error && (
        <div className="alert alert-danger py-2 small mb-3" role="alert">
          {error}
        </div>
      )}
      {success && (
        <div className="alert alert-success py-2 small mb-3" role="status">
          Password updated. Redirecting to sign in...
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <PasswordInput
          id="new-password"
          label="New Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="New Password"
          autoComplete="new-password"
          required
        />

        <PasswordInput
          id="confirm-new-password"
          label="Confirm New Password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Confirm New Password"
          autoComplete="new-password"
          required
        />

        <AuthButton loading={submitting} loadingText="Updating...">
          Update Password
        </AuthButton>
      </form>
    </AuthLayout>
  );
}

export default ResetPassword;
