import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AtSign, Mail, User, X } from 'lucide-react';
import AuthBackButton from '../components/auth/AuthBackButton';
import AuthBrand from '../components/auth/AuthBrand';
import AuthButton from '../components/auth/AuthButton';
import AuthInput from '../components/auth/AuthInput';
import AuthLayout from '../components/auth/AuthLayout';
import GoogleAuthButton from '../components/auth/GoogleAuthButton';
import OrDivider from '../components/auth/OrDivider';
import PasswordInput from '../components/auth/PasswordInput';
import { useAuth } from '../hooks/useAuth';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_PATTERN = /^[A-Za-z0-9_]{3,30}$/;

function Register() {
  const { signUp, signInWithGoogle } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [agreedTerms, setAgreedTerms] = useState(true);
  const [policyModal, setPolicyModal] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [oauthLoading, setOauthLoading] = useState(false);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    if (!fullName.trim()) {
      setError('Full name is required.');
      return;
    }
    const cleanUsername = username.trim().toLowerCase();
    if (!cleanUsername) {
      setError('Username is required.');
      return;
    }
    if (!USERNAME_PATTERN.test(cleanUsername)) {
      setError('Username must be 3–30 characters and contain only letters, numbers, and underscores.');
      return;
    }
    if (!EMAIL_PATTERN.test(email.trim())) {
      setError('Please enter a valid email address.');
      return;
    }
    if (password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      setError(
        'Password must be at least 8 characters and include at least one letter and one number.'
      );
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    if (!agreedTerms) {
      setError('Please agree to the Terms of Service and Privacy Policy.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await signUp(
        email.trim(),
        password,
        fullName.trim(),
        cleanUsername
      );
      if (data?.session) {
        setSuccessMsg('Account created and signed in.');
        navigate('/dashboard', { replace: true });
      } else {
        setSuccessMsg(
          'Registration successful. Please check your email to confirm your account before signing in.'
        );
      }
    } catch (err) {
      setError(err?.message || 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError(null);
    setOauthLoading(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setError(err?.message || 'Unable to start Google authentication.');
      setOauthLoading(false);
    }
  };

  return (
    <AuthLayout cardClassName="cbl-auth-glass-card--compact">
      <AuthBackButton />
      <AuthBrand />

      <div className="text-center mb-3">
        <h1 className="cbl-auth-title mb-2">Create Your Account</h1>
        <p className="cbl-auth-subtitle mb-0 mx-auto" style={{ maxWidth: '38ch' }}>
          Join Cyber Black LogX and bring intelligence to your security
          operations.
        </p>
      </div>

      {error && (
        <div className="alert alert-danger py-2 small mb-3" role="alert">
          {error}
        </div>
      )}
      {successMsg && (
        <div className="alert alert-success py-2 small mb-3" role="status">
          {successMsg}
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <AuthInput
          id="reg-name"
          label="Full Name"
          type="text"
          icon={User}
          value={fullName}
          onChange={(e) => setFullName(e.target.value)}
          placeholder="Full Name"
          autoComplete="name"
          required
        />

        <AuthInput
          id="reg-username"
          label="Username"
          type="text"
          icon={AtSign}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder="Username (e.g. rohith25)"
          autoComplete="username"
          required
        />

        <AuthInput
          id="reg-email"
          label="Email Address"
          type="email"
          icon={Mail}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Email Address"
          autoComplete="email"
          required
        />

        <PasswordInput
          id="reg-password"
          label="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password"
          autoComplete="new-password"
          required
        />

        <PasswordInput
          id="reg-confirm"
          label="Confirm Password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Confirm Password"
          autoComplete="new-password"
          required
        />

        <div className="d-flex align-items-start gap-2 mb-3 px-1">
          <input
            id="reg-terms"
            type="checkbox"
            className="cbl-auth-checkbox mt-1"
            checked={agreedTerms}
            onChange={(e) => setAgreedTerms(e.target.checked)}
          />
          <label
            htmlFor="reg-terms"
            className="small mb-0"
            style={{ color: 'var(--cbl-navy-secondary)', lineHeight: 1.45, cursor: 'pointer' }}
          >
            I agree to the{' '}
            <button
              type="button"
              className="cbl-auth-link border-0 bg-transparent p-0"
              onClick={() => setPolicyModal('terms')}
            >
              Terms of Service
            </button>{' '}
            and{' '}
            <button
              type="button"
              className="cbl-auth-link border-0 bg-transparent p-0"
              onClick={() => setPolicyModal('privacy')}
            >
              Privacy Policy
            </button>
          </label>
        </div>

        <AuthButton loading={submitting} loadingText="Creating account...">
          Create Account
        </AuthButton>
      </form>

      <OrDivider />

      <GoogleAuthButton
        onClick={handleGoogleSignIn}
        disabled={submitting || oauthLoading}
      />

      <p className="text-center small mt-3 mb-0" style={{ color: 'var(--cbl-navy-secondary)' }}>
        Already have an account?{' '}
        <Link to="/login" className="cbl-auth-link">
          Sign In
        </Link>
      </p>

      {policyModal && (
        <div
          className="position-fixed top-0 start-0 w-100 h-100 d-flex align-items-center justify-content-center p-3"
          style={{ background: 'rgba(17, 21, 46, 0.5)', zIndex: 2000 }}
          role="dialog"
          aria-modal="true"
          onClick={() => setPolicyModal(null)}
        >
          <div
            className="cbl-card p-4 w-100"
            style={{ maxWidth: '460px', background: '#ffffff' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="d-flex justify-content-between align-items-center mb-2">
              <h2 className="h5 fw-bold mb-0">
                {policyModal === 'terms' ? 'Terms of Service' : 'Privacy Policy'}
              </h2>
              <button
                type="button"
                className="btn btn-sm btn-light border"
                aria-label="Close modal"
                onClick={() => setPolicyModal(null)}
              >
                <X size={16} />
              </button>
            </div>
            <p className="small text-secondary mb-3">
              {policyModal === 'terms'
                ? 'Cyber Black LogX is an academic security log analysis platform. Authorized users agree to analyze only permitted authentication logs and follow responsible incident response practices.'
                : 'Your account credentials are managed securely by Supabase Auth. Operational alerts, incidents, and audit logs are strictly isolated to your authenticated user identity via Row Level Security.'}
            </p>
            <div className="text-end">
              <button
                type="button"
                className="cbl-btn-primary cbl-btn-sm"
                onClick={() => setPolicyModal(null)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </AuthLayout>
  );
}

export default Register;
