import { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import AuthBrand from '../components/auth/AuthBrand';
import AuthLayout from '../components/auth/AuthLayout';
import { useSettings } from '../context/SettingsContext';
import { useAuth } from '../hooks/useAuth';
import { supabase } from '../services/supabase';

function parseOAuthParams(search, hash) {
  const query = new URLSearchParams(search || '');
  const hashClean = (hash || '').startsWith('#') ? hash.slice(1) : hash || '';
  const hashParams = new URLSearchParams(hashClean);

  const errorCode = query.get('error') || hashParams.get('error');
  const errorDesc =
    query.get('error_description') || hashParams.get('error_description');
  const code = query.get('code');

  return { errorCode, errorDesc, code };
}

function formatOAuthError(errorCode, errorDesc) {
  const codeLower = (errorCode || '').toLowerCase();
  const descLower = (errorDesc || '').toLowerCase();
  if (codeLower === 'access_denied' || descLower.includes('cancel')) {
    return 'Google sign-in was cancelled. Please try again when ready.';
  }
  if (errorDesc) {
    return errorDesc;
  }
  return 'Google authentication failed. Please try again.';
}

function AuthCallbackPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { refreshProfile } = useAuth();
  const { refreshSettings } = useSettings();
  const [error, setError] = useState(null);

  useEffect(() => {
    let active = true;

    const completeOAuth = async () => {
      const { errorCode, errorDesc, code } = parseOAuthParams(
        location.search,
        location.hash
      );

      if (errorCode || errorDesc) {
        const msg = formatOAuthError(errorCode, errorDesc);
        if (active) {
          navigate('/login', { replace: true, state: { oauthError: msg } });
        }
        return;
      }

      if (!supabase) {
        if (active) {
          setError('Supabase authentication is not configured.');
        }
        return;
      }

      try {
        let {
          data: { session: currentSession },
          error: sessionError,
        } = await supabase.auth.getSession();

        if (!currentSession && code && typeof supabase.auth.exchangeCodeForSession === 'function') {
          const { data: exchanged, error: exchangeErr } =
            await supabase.auth.exchangeCodeForSession(code);
          if (exchangeErr) throw exchangeErr;
          currentSession = exchanged?.session || null;
        }

        if (sessionError) throw sessionError;

        if (!currentSession) {
          // Wait briefly for Supabase onAuthStateChange URL detection to settle
          await new Promise((resolve) => setTimeout(resolve, 400));
          const retry = await supabase.auth.getSession();
          currentSession = retry?.data?.session || null;
        }

        if (!currentSession) {
          if (active) {
            navigate('/login', {
              replace: true,
              state: {
                oauthError: 'Google authentication could not establish a session. Please try again.',
              },
            });
          }
          return;
        }

        await refreshProfile();

        let targetPath = '/dashboard';
        try {
          const loaded = await refreshSettings();
          const preferred = loaded?.general?.default_landing_page;
          if (preferred && typeof preferred === 'string' && preferred.startsWith('/')) {
            targetPath = preferred;
          }
        } catch {
          // Fall back to /dashboard if settings fetch fails
        }

        if (active) {
          navigate(targetPath, { replace: true });
        }
      } catch (err) {
        if (active) {
          navigate('/login', {
            replace: true,
            state: {
              oauthError: err?.message || 'Google authentication failed. Please try again.',
            },
          });
        }
      }
    };

    completeOAuth();
    return () => {
      active = false;
    };
  }, [location.hash, location.search, navigate, refreshProfile]);

  return (
    <AuthLayout>
      <AuthBrand />
      <div className="text-center py-3">
        {error ? (
          <>
            <div className="alert alert-danger py-2 small mb-3" role="alert">
              {error}
            </div>
            <Link to="/login" className="cbl-auth-link small">
              Return to Sign In
            </Link>
          </>
        ) : (
          <>
            <div className="spinner-border text-primary mb-3" role="status">
              <span className="visually-hidden">Completing Google sign-in...</span>
            </div>
            <h1 className="h5 fw-bold mb-1">Completing Sign-In</h1>
            <p className="cbl-auth-subtitle small mb-0">
              Verifying your Google session and initializing your analyst workspace...
            </p>
          </>
        )}
      </div>
    </AuthLayout>
  );
}

export default AuthCallbackPage;
