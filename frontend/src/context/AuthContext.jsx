import { createContext, useCallback, useEffect, useRef, useState } from 'react';
import {
  fetchAuthMe,
  loginWithIdentifierApi,
  registerAccountApi,
  setAuthToken,
  updateProfileApi,
} from '../services/api';
import { isSupabaseConfigured, supabase } from '../services/supabase';

export const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState(null);
  const [user, setUser] = useState(null);
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(true);
  const [authError, setAuthError] = useState(null);
  const lastSyncedTokenRef = useRef(null);

  const syncBackendProfile = useCallback(async (activeSession) => {
    if (!activeSession?.access_token) {
      lastSyncedTokenRef.current = null;
      setProfile(null);
      return null;
    }
    if (lastSyncedTokenRef.current === activeSession.access_token) {
      return null;
    }
    lastSyncedTokenRef.current = activeSession.access_token;
    try {
      setAuthToken(activeSession.access_token);
      const data = await fetchAuthMe();
      setProfile(data?.profile || null);
      return data?.profile || null;
    } catch {
      lastSyncedTokenRef.current = null;
      // Backend or DB migration may be offline; keep Supabase auth session intact.
      setProfile(null);
      return null;
    }
  }, []);

  useEffect(() => {
    let mounted = true;

    if (!isSupabaseConfigured || !supabase) {
      setLoading(false);
      return () => {
        mounted = false;
      };
    }

    const initSession = async () => {
      try {
        const {
          data: { session: currentSession },
          error,
        } = await supabase.auth.getSession();
        if (error) throw error;
        if (!mounted) return;

        setSession(currentSession);
        setUser(currentSession?.user || null);
        setAuthToken(currentSession?.access_token || null);
        if (mounted) {
          setLoading(false);
        }
        if (currentSession) {
          void syncBackendProfile(currentSession);
        }
      } catch (err) {
        if (mounted) {
          setAuthError(err?.message || 'Failed to restore authentication session.');
        }
      } finally {
        if (mounted) {
          setLoading(false);
        }
      }
    };

    initSession();

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event, nextSession) => {
      if (!mounted || event === 'INITIAL_SESSION') return;
      setSession(nextSession);
      setUser(nextSession?.user || null);
      setAuthToken(nextSession?.access_token || null);
      setLoading(false);
      if (nextSession) {
        void syncBackendProfile(nextSession);
      } else {
        setProfile(null);
      }
    });

    return () => {
      mounted = false;
      subscription?.unsubscribe();
    };
  }, [syncBackendProfile]);

  const signUp = async (email, password, fullName = '', username = '') => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    setAuthError(null);
    const cleanUsername = (username || '').trim();
    try {
      const payload = {
        full_name: fullName,
        email,
        password,
        redirect_to: `${window.location.origin}/login`,
      };
      if (cleanUsername) {
        payload.username = cleanUsername;
      }
      const res = await registerAccountApi(payload);
      if (res?.session?.access_token && res?.session?.refresh_token) {
        const { data: sessionData } = await supabase.auth.setSession({
          access_token: res.session.access_token,
          refresh_token: res.session.refresh_token,
        });
        setSession(sessionData?.session || null);
        setUser(sessionData?.session?.user || null);
        setProfile(res?.profile || null);
      }
      return res;
    } catch (err) {
      if (err?.response) {
        const msg = err.response.data?.detail || 'Registration failed.';
        setAuthError(msg);
        throw new Error(msg);
      }
      // Fallback if Flask backend is unreachable
      const metadata = { full_name: fullName };
      if (cleanUsername) {
        metadata.username = cleanUsername;
      }
      const { data, error } = await supabase.auth.signUp({
        email,
        password,
        options: {
          data: metadata,
          emailRedirectTo: `${window.location.origin}/login`,
        },
      });
      if (error) {
        setAuthError(error.message);
        throw error;
      }
      return data;
    }
  };

  const signIn = async (identifier, password) => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    setAuthError(null);
    const cleanIdentifier = (identifier || '').trim().toLowerCase();
    if (!cleanIdentifier || !password) {
      const msg = 'Email address or username and password are required.';
      setAuthError(msg);
      throw new Error(msg);
    }

    const isEmailLogin = cleanIdentifier.includes('@');
    let data = null;
    let error = null;

    const signInViaBackend = async () => {
      const res = await loginWithIdentifierApi(cleanIdentifier, password);
      if (res?.session?.access_token && res?.session?.refresh_token) {
        try {
          const { data: sessionData } = await supabase.auth.setSession({
            access_token: res.session.access_token,
            refresh_token: res.session.refresh_token,
          });
          const activeSession = sessionData?.session || {
            access_token: res.session.access_token,
            refresh_token: res.session.refresh_token,
            user: res.user,
          };
          setSession(activeSession);
          setUser(activeSession.user || res.user || null);
          setAuthToken(activeSession.access_token);
          if (res?.profile) {
            lastSyncedTokenRef.current = activeSession.access_token;
            setProfile(res.profile);
          }
          return { session: activeSession, user: activeSession.user || res.user };
        } catch {
          const fallbackSession = {
            access_token: res.session.access_token,
            refresh_token: res.session.refresh_token,
            user: res.user,
          };
          setSession(fallbackSession);
          setUser(res.user || null);
          setAuthToken(res.session.access_token);
          if (res?.profile) {
            lastSyncedTokenRef.current = activeSession.access_token;
            setProfile(res.profile);
          }
          return { session: fallbackSession, user: res.user };
        }
      }
      throw new Error('Authentication succeeded but no active session was returned.');
    };

    if (!isEmailLogin) {
      try {
        return await signInViaBackend();
      } catch (backendErr) {
        const msg =
          backendErr?.response?.data?.message ||
          backendErr?.response?.data?.detail ||
          backendErr?.message ||
          'Invalid email/username or password.';
        setAuthError(msg);
        throw new Error(msg);
      }
    }

    try {
      const res = await supabase.auth.signInWithPassword({
        email: cleanIdentifier,
        password,
      });
      data = res?.data;
      error = res?.error;
    } catch (networkErr) {
      error = networkErr;
    }

    const isNetworkFailure = (err) => {
      const msg = (err?.message || '').toLowerCase();
      return (
        msg.includes('failed to fetch') ||
        msg.includes('networkerror') ||
        msg.includes('network request failed') ||
        msg.includes('load failed')
      );
    };

    if (error && isNetworkFailure(error)) {
      try {
        return await signInViaBackend();
      } catch (backendErr) {
        if (backendErr?.response?.data?.message) {
          const msg = backendErr.response.data.message;
          setAuthError(msg);
          throw new Error(msg);
        }
        const msg =
          'Unable to reach the authentication service. Check your internet connection, VPN, or browser extensions and try again.';
        setAuthError(msg);
        throw new Error(msg);
      }
    }

    if (error) {
      const rawMsg = (error.message || '').toLowerCase();
      let friendlyMsg = error.message || 'Unable to sign in.';
      if (rawMsg.includes('invalid login credentials')) {
        friendlyMsg = 'Invalid email or password.';
      } else if (rawMsg.includes('email not confirmed')) {
        friendlyMsg = 'Please confirm your email address before signing in.';
      } else if (isNetworkFailure(error)) {
        friendlyMsg =
          'Unable to reach the authentication service. Check your internet connection, VPN, or browser extensions and try again.';
      }
      setAuthError(friendlyMsg);
      throw new Error(friendlyMsg);
    }
    if (!data?.session) {
      const msg = 'Authentication succeeded but no active session was returned.';
      setAuthError(msg);
      throw new Error(msg);
    }

    setSession(data.session);
    setUser(data.user || data.session.user);
    setAuthToken(data.session.access_token);
    await syncBackendProfile(data.session);
    return data;
  };

  const signOut = async () => {
    if (!supabase) return;
    setAuthError(null);
    const { error } = await supabase.auth.signOut();
    setSession(null);
    setUser(null);
    setProfile(null);
    setAuthToken(null);
    if (error) {
      setAuthError(error.message);
      throw error;
    }
  };

  const signInWithGoogle = async () => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    setAuthError(null);
    const { data, error } = await supabase.auth.signInWithOAuth({
      provider: 'google',
      options: {
        redirectTo: `${window.location.origin}/auth/callback`,
      },
    });
    if (error) {
      setAuthError(error.message);
      throw error;
    }
    return data;
  };

  const resetPasswordForEmail = async (email) => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    setAuthError(null);
    const { data, error } = await supabase.auth.resetPasswordForEmail(email, {
      redirectTo: `${window.location.origin}/reset-password`,
    });
    if (error) {
      setAuthError(error.message);
      throw error;
    }
    return data;
  };

  const updatePassword = async (newPassword) => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    setAuthError(null);
    const { data, error } = await supabase.auth.updateUser({
      password: newPassword,
    });
    if (error) {
      setAuthError(error.message);
      throw error;
    }
    return data;
  };

  const changePasswordWithVerification = async (currentPassword, newPassword) => {
    if (!supabase || !user?.email) {
      throw new Error('Authenticated user session is required.');
    }
    setAuthError(null);
    const { error: verifyErr } = await supabase.auth.signInWithPassword({
      email: user.email,
      password: currentPassword,
    });
    if (verifyErr) {
      throw new Error('Current password is incorrect.');
    }
    return updatePassword(newPassword);
  };

  const updateEmailAddress = async (newEmail) => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    setAuthError(null);
    const { data, error } = await supabase.auth.updateUser({
      email: newEmail.trim(),
    });
    if (error) {
      setAuthError(error.message);
      throw error;
    }
    return data;
  };

  const resendVerificationEmail = async () => {
    if (!supabase || !user?.email) {
      throw new Error('Authenticated user email is required.');
    }
    const { error } = await supabase.auth.resend({
      type: 'signup',
      email: user.email,
    });
    if (error) throw error;
  };

  const signOutOtherSessions = async () => {
    if (!supabase) throw new Error('Supabase authentication is not configured.');
    const { error } = await supabase.auth.signOut({ scope: 'others' });
    if (error) throw error;
  };

  const updateProfile = async (payload) => {
    const res = await updateProfileApi(payload);
    if (res?.profile) {
      setProfile((prev) => ({ ...(prev || {}), ...res.profile }));
    }
    if (supabase && (payload?.full_name !== undefined || payload?.username !== undefined)) {
      try {
        const metaUpdates = {};
        if (payload.full_name !== undefined) metaUpdates.full_name = payload.full_name;
        if (payload.username !== undefined) metaUpdates.username = payload.username;
        const { data: userRes } = await supabase.auth.updateUser({ data: metaUpdates });
        if (userRes?.user) {
          setUser(userRes.user);
        }
      } catch {
        // Non-blocking metadata sync; backend profile is already persisted.
      }
    }
    return res?.profile;
  };

  const value = {
    session,
    user,
    profile,
    loading,
    authError,
    isAuthenticated: Boolean(session?.user),
    isSupabaseConfigured,
    signUp,
    signIn,
    signInWithGoogle,
    signOut,
    resetPasswordForEmail,
    updatePassword,
    changePasswordWithVerification,
    updateEmailAddress,
    resendVerificationEmail,
    signOutOtherSessions,
    refreshProfile: () => syncBackendProfile(session),
    updateProfile,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
