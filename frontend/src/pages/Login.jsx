import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Mail } from 'lucide-react';
import AuthBackButton from '../components/auth/AuthBackButton';
import AuthBrand from '../components/auth/AuthBrand';
import AuthButton from '../components/auth/AuthButton';
import AuthInput from '../components/auth/AuthInput';
import AuthLayout from '../components/auth/AuthLayout';
import GoogleAuthButton from '../components/auth/GoogleAuthButton';
import OrDivider from '../components/auth/OrDivider';
import PasswordInput from '../components/auth/PasswordInput';
import { useSettings } from '../context/SettingsContext';
import { useAuth } from '../hooks/useAuth';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_PATTERN = /^[A-Za-z0-9_]{3,30}$/;

function Login() {
  const { signIn, signInWithGoogle } = useAuth();
  const { refreshSettings } = useSettings();
  const navigate = useNavigate();
  const location = useLocation();
  const explicitRedirect = location.state?.from?.pathname || null;

  const [email, setEmail] = useState(
    () => window.localStorage.getItem('cbl_remember_email') || ''
  );
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [oauthLoading, setOauthLoading] = useState(false);
  const [error, setError] = useState(() => location.state?.oauthError || null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (submitting) return;

    setError(null);
    const cleanIdentifier = email.trim();
    if (!cleanIdentifier) {
      setError('Email address or username is required.');
      return;
    }
    if (cleanIdentifier.includes('@') && !EMAIL_PATTERN.test(cleanIdentifier)) {
      setError('Please enter a valid email address.');
      return;
    }
    if (!cleanIdentifier.includes('@') && !USERNAME_PATTERN.test(cleanIdentifier)) {
      setError('Username must be 3–30 characters (letters, numbers, and underscores only).');
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }

    setSubmitting(true);
    try {
      if (rememberMe) {
        window.localStorage.setItem('cbl_remember_email', cleanIdentifier);
      } else {
        window.localStorage.removeItem('cbl_remember_email');
      }
      await signIn(cleanIdentifier, password);
      let targetPath = explicitRedirect || '/dashboard';
      if (!explicitRedirect) {
        try {
          const loaded = await refreshSettings();
          const preferred = loaded?.general?.default_landing_page;
          if (preferred && typeof preferred === 'string' && preferred.startsWith('/')) {
            targetPath = preferred;
          }
        } catch {
          // Fall back to /dashboard if settings fetch fails
        }
      }
      navigate(targetPath, { replace: true });
    } catch (err) {
      setError(err?.message || 'Invalid email/username or password.');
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

      <div className="text-center mb-4">
        <h1 className="cbl-auth-title mb-2">Welcome Back</h1>
        <p className="cbl-auth-subtitle mb-0 mx-auto" style={{ maxWidth: '34ch' }}>
          Sign in to your account and continue your security operations.
        </p>
      </div>

      {error && (
        <div className="alert alert-danger py-2 small mb-3" role="alert">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <AuthInput
          id="login-email"
          label="Email Address or Username"
          type="text"
          icon={Mail}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Enter your email address or username"
          autoComplete="username"
          required
        />

        <PasswordInput
          id="login-password"
          label="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password"
          autoComplete="current-password"
          required
        />

        <div className="d-flex justify-content-between align-items-center mb-4 px-1">
          <label
            className="d-inline-flex align-items-center gap-2 small mb-0"
            style={{ color: 'var(--cbl-navy-secondary)', cursor: 'pointer' }}
          >
            <input
              type="checkbox"
              className="cbl-auth-checkbox"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
            />
            <span>Remember Me</span>
          </label>

          <Link
            to="/forgot-password"
            state={
              email.trim() && !email.includes('@')
                ? { usernameNotice: true }
                : undefined
            }
            className="cbl-auth-link small"
          >
            Forgot Password?
          </Link>
        </div>

        <AuthButton loading={submitting} loadingText="Signing in...">
          Sign In
        </AuthButton>
      </form>

      <OrDivider />

      <GoogleAuthButton
        onClick={handleGoogleSignIn}
        disabled={submitting || oauthLoading}
      />

      <p className="text-center small mt-4 mb-0" style={{ color: 'var(--cbl-navy-secondary)' }}>
        Don&apos;t have an account?{' '}
        <Link to="/register" className="cbl-auth-link">
          Create Account
        </Link>
      </p>
    </AuthLayout>
  );
}

export default Login;
