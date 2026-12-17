import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  BadgeCheck,
  Building2,
  Camera,
  CheckCircle2,
  Clock,
  KeyRound,
  LogOut,
  Mail,
  MailCheck,
  MapPin,
  Phone,
  Save,
  Shield,
  Sliders,
  Trash2,
  User,
  UserCheck,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { useAuthenticatedAvatarUrl } from '../hooks/useAuthenticatedAvatarUrl';
import {
  fetchProfile,
  fetchProfileAccountApi,
  fetchProfileActivityApi,
  fetchProfilePreferencesApi,
  removeProfileAvatarApi,
  updateProfilePreferencesApi,
  uploadProfileAvatarApi,
} from '../services/api';

const PROFILE_TABS = [
  { id: 'personal', label: 'Personal Information', icon: User },
  { id: 'account', label: 'Account Information', icon: UserCheck },
  { id: 'security', label: 'Account Security', icon: Shield },
  { id: 'activity', label: 'Activity', icon: Activity },
  { id: 'preferences', label: 'Preferences', icon: Sliders },
];

const ACTION_LABELS = {
  USER_LOGIN: 'Signed in to account',
  UPDATE_PROFILE: 'Updated profile details',
  UPLOAD_AVATAR: 'Updated profile photo',
  REMOVE_AVATAR: 'Removed profile photo',
  UPDATE_PREFERENCES: 'Updated preferences',
  UPDATE_SETTINGS: 'Updated application settings',
  RESET_SETTINGS: 'Reset settings to defaults',
  GENERATE_REPORT: 'Generated a report',
  CREATE_INCIDENT: 'Created an incident',
  UPDATE_INCIDENT: 'Updated an incident',
};

function formatDate(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso);
  return dt.toLocaleString([], {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatActionLabel(action) {
  if (!action) return 'Account activity';
  if (ACTION_LABELS[action]) return ACTION_LABELS[action];
  return String(action)
    .toLowerCase()
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function getInitials(name) {
  const parts = String(name || 'U')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return 'U';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function ProfilePage() {
  const {
    user,
    profile,
    session,
    updateProfile,
    refreshProfile,
    changePasswordWithVerification,
    updateEmailAddress,
    resendVerificationEmail,
    signOutOtherSessions,
    signOut,
  } = useAuth();

  const fileInputRef = useRef(null);
  const fullNameInputRef = useRef(null);
  const profileRef = useRef(profile);
  profileRef.current = profile;
  const avatarMenuRef = useRef(null);

  const [activeTab, setActiveTab] = useState('personal');
  const [isEditingPersonal, setIsEditingPersonal] = useState(false);
  const [avatarMenuOpen, setAvatarMenuOpen] = useState(false);
  const [completionPct, setCompletionPct] = useState(0);
  const [accountInfo, setAccountInfo] = useState(null);
  const [activityLogs, setActivityLogs] = useState([]);
  const [loadingExtra, setLoadingExtra] = useState(true);

  // Personal form state
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [usernameError, setUsernameError] = useState('');
  const [emailInput, setEmailInput] = useState('');
  const [securityEmailInput, setSecurityEmailInput] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [location, setLocation] = useState('');
  const [professionalTitle, setProfessionalTitle] = useState('');
  const [organization, setOrganization] = useState('');
  const [bio, setBio] = useState('');

  // Preferences state
  const [prefDisplayName, setPrefDisplayName] = useState('');
  const [dashboardDensity, setDashboardDensity] = useState('comfortable');
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [themePref, setThemePref] = useState('lavender');

  // Security password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');

  const [saving, setSaving] = useState(false);
  const [emailSaving, setEmailSaving] = useState(false);
  const [sessionBusy, setSessionBusy] = useState(false);
  const [avatarBusy, setAvatarBusy] = useState(false);
  const [avatarPreviewUrl, setAvatarPreviewUrl] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const hydratePersonalForm = useCallback(
    (prof) => {
      const resolvedEmail = user?.email || prof?.email || '';
      setFullName(prof?.full_name || '');
      setUsername(prof?.username || '');
      setUsernameError('');
      setEmailInput(resolvedEmail);
      setSecurityEmailInput(resolvedEmail);
      setPhoneNumber(prof?.phone_number || '');
      setLocation(prof?.location || '');
      setProfessionalTitle(prof?.professional_title || '');
      setOrganization(prof?.organization || '');
      setBio(prof?.bio || '');
    },
    [user?.email]
  );

  const loadProfileData = useCallback(async () => {
    setLoadingExtra(true);
    try {
      const [profRes, accRes, prefRes, actRes] = await Promise.all([
        fetchProfile(),
        fetchProfileAccountApi(),
        fetchProfilePreferencesApi(),
        fetchProfileActivityApi(20),
      ]);
      const p = profRes?.profile || profileRef.current;
      hydratePersonalForm(p);
      setCompletionPct(Number(profRes?.completion_pct || 0));
      setAccountInfo(accRes?.account || null);
      const prefs = prefRes?.preferences || {};
      setPrefDisplayName(prefs.preferred_display_name || '');
      setDashboardDensity(prefs.dashboard_density || 'comfortable');
      setEmailAlerts(prefs.email_alerts !== false);
      setThemePref(prefs.theme || 'lavender');
      setActivityLogs(actRes?.activity || []);
    } catch (err) {
      hydratePersonalForm(profileRef.current);
      setErrorMsg((prev) => prev || err?.response?.data?.detail || err?.message || '');
    } finally {
      setLoadingExtra(false);
    }
  }, [hydratePersonalForm]);

  useEffect(() => {
    return () => {
      if (avatarPreviewUrl && avatarPreviewUrl.startsWith('blob:')) {
        window.URL.revokeObjectURL(avatarPreviewUrl);
      }
    };
  }, [avatarPreviewUrl]);

  useEffect(() => {
    loadProfileData();
  }, [loadProfileData]);

  useEffect(() => {
    if (!avatarMenuOpen) return undefined;
    const handleOutside = (event) => {
      if (avatarMenuRef.current && !avatarMenuRef.current.contains(event.target)) {
        setAvatarMenuOpen(false);
      }
    };
    const handleEscape = (event) => {
      if (event.key === 'Escape') {
        setAvatarMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, [avatarMenuOpen]);

  const handleTabChange = (tabId) => {
    setActiveTab(tabId);
    if (tabId !== 'personal') {
      setIsEditingPersonal(false);
    }
    setErrorMsg('');
    setStatusMsg('');
  };

  const handleSavePersonal = async (e) => {
    e?.preventDefault();
    if (!isEditingPersonal || saving) return;
    const trimmedUsername = username.trim().toLowerCase();
    const hadUsername = Boolean((profile?.username || '').trim());
    if (trimmedUsername || hadUsername) {
      if (!/^[a-z0-9_]{3,30}$/.test(trimmedUsername)) {
        setUsernameError(
          'Username must be 3–30 characters and contain only letters, numbers, and underscores.'
        );
        return;
      }
    }
    setUsernameError('');
    setSaving(true);
    setErrorMsg('');
    setStatusMsg('');

    try {
      const payload = {
        full_name: fullName.trim(),
        phone_number: phoneNumber.trim(),
        location: location.trim(),
        professional_title: professionalTitle.trim(),
        organization: organization.trim(),
        bio: bio.trim(),
      };
      if (trimmedUsername) {
        payload.username = trimmedUsername;
      }
      await updateProfile(payload);

      const trimmedEmail = emailInput.trim().toLowerCase();
      if (trimmedEmail && user?.email && trimmedEmail !== user.email.toLowerCase()) {
        await updateEmailAddress(trimmedEmail);
        setStatusMsg(
          'Profile saved. Please check your new email inbox to confirm the email address change.'
        );
      } else {
        setStatusMsg('Profile information saved successfully.');
      }
      await loadProfileData();
      setIsEditingPersonal(false);
    } catch (err) {
      const msg =
        err?.response?.data?.detail ||
        err?.message ||
        'Failed to save profile changes.';
      if (msg.toLowerCase().includes('username')) {
        setUsernameError(msg);
      }
      setErrorMsg(msg);
    } finally {
      setSaving(false);
    }
  };

  const handleResetPersonal = () => {
    setErrorMsg('');
    setStatusMsg('');
    hydratePersonalForm(profile);
  };

  const handleCancelPersonalEdit = () => {
    setErrorMsg('');
    setStatusMsg('');
    hydratePersonalForm(profile);
    setIsEditingPersonal(false);
  };

  const handleAvatarSelected = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    const allowed = ['image/png', 'image/jpeg', 'image/webp'];
    if (!allowed.includes(file.type)) {
      setErrorMsg('Please select a PNG, JPG, or WEBP image.');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setErrorMsg('Profile photo must be 5 MB or smaller.');
      return;
    }

    const preview = window.URL.createObjectURL(file);
    setAvatarPreviewUrl((prev) => {
      if (prev && prev.startsWith('blob:')) {
        window.URL.revokeObjectURL(prev);
      }
      return preview;
    });
    setAvatarBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    try {
      await uploadProfileAvatarApi(file);
      await refreshProfile();
      await loadProfileData();
      setStatusMsg('Profile photo updated successfully.');
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail ||
        err?.message ||
        'Failed to upload profile photo.'
      );
      setAvatarPreviewUrl('');
    } finally {
      setAvatarBusy(false);
    }
  };

  const handleRemoveAvatar = async () => {
    if (avatarBusy) return;
    setAvatarBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    try {
      await removeProfileAvatarApi();
      setAvatarPreviewUrl('');
      await refreshProfile();
      await loadProfileData();
      setStatusMsg('Profile photo removed.');
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail ||
        err?.message ||
        'Unable to remove profile photo.'
      );
    } finally {
      setAvatarBusy(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    if (saving) return;
    setErrorMsg('');
    setStatusMsg('');

    if (!currentPassword) {
      setErrorMsg('Current password is required.');
      return;
    }
    if (
      newPassword.length < 8 ||
      !/[A-Za-z]/.test(newPassword) ||
      !/\d/.test(newPassword)
    ) {
      setErrorMsg(
        'New password must be at least 8 characters and include a letter and a number.'
      );
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setErrorMsg('New passwords do not match.');
      return;
    }

    setSaving(true);
    try {
      await changePasswordWithVerification(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      setStatusMsg('Password updated successfully.');
    } catch (err) {
      setErrorMsg(err?.message || 'Unable to update password.');
    } finally {
      setSaving(false);
    }
  };

  const handleUpdateEmailSecurity = async (e) => {
    e.preventDefault();
    if (emailSaving) return;
    setErrorMsg('');
    setStatusMsg('');

    const trimmed = securityEmailInput.trim().toLowerCase();
    if (!trimmed || !trimmed.includes('@')) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }
    if (user?.email && trimmed === user.email.toLowerCase()) {
      setErrorMsg('Enter a different email address to update.');
      return;
    }

    setEmailSaving(true);
    try {
      await updateEmailAddress(trimmed);
      setStatusMsg('Confirmation link sent. Check your new email inbox to complete the update.');
    } catch (err) {
      setErrorMsg(err?.message || 'Unable to update email address.');
    } finally {
      setEmailSaving(false);
    }
  };

  const handleSavePreferences = async (e) => {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    setErrorMsg('');
    setStatusMsg('');
    try {
      await updateProfilePreferencesApi({
        preferred_display_name: prefDisplayName.trim(),
        dashboard_density: dashboardDensity,
        email_alerts: emailAlerts,
        theme: themePref,
      });
      setStatusMsg('Preferences saved successfully.');
      await Promise.all([loadProfileData(), refreshProfile()]);
      setIsEditingPersonal(false);
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail ||
        err?.message ||
        'Failed to save preferences.'
      );
    } finally {
      setSaving(false);
    }
  };

  const shownName =
    fullName || profile?.full_name || user?.email?.split('@')[0] || 'User Profile';
  const rawAvatarSrc =
    avatarPreviewUrl ||
    profile?.profile_image ||
    profile?.avatar_url ||
    user?.user_metadata?.avatar_url ||
    user?.user_metadata?.picture ||
    '';
  const avatarSrc = useAuthenticatedAvatarUrl(rawAvatarSrc);
  const accountTypeLabel = String(accountInfo?.role || profile?.role || 'Standard')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());

  return (
    <div className="cbl-profile-page">
      <div className="cbl-profile-header">
        <div>
          <h1 className="cbl-dash-welcome-title mb-1">Profile</h1>
          <p className="cbl-dash-welcome-sub mb-0">
            Manage your personal details, account information, and security preferences.
          </p>
        </div>
      </div>

      {errorMsg ? (
        <div
          className="alert alert-danger d-flex align-items-center gap-2 rounded-4 mb-4 small"
          role="alert"
        >
          <AlertCircle size={16} />
          <span>{errorMsg}</span>
        </div>
      ) : null}

      {statusMsg ? (
        <div
          className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-4 small"
          role="status"
        >
          <CheckCircle2 size={16} />
          <span>{statusMsg}</span>
        </div>
      ) : null}

      {/* Profile Overview Card */}
      <section className="cbl-profile-overview mb-4" aria-label="Profile overview">
        <div className="cbl-profile-overview-main">
          <div className="cbl-profile-avatar-wrap position-relative" ref={avatarMenuRef}>
            <button
              type="button"
              className="btn p-0 border-0 bg-transparent position-relative d-block"
              onClick={() => setAvatarMenuOpen((prev) => !prev)}
              disabled={avatarBusy}
              aria-haspopup="menu"
              aria-expanded={avatarMenuOpen}
              aria-label="Profile photo options"
              title="Click to upload, update, or remove profile photo"
            >
              {avatarSrc ? (
                <img src={avatarSrc} alt={shownName} className="cbl-profile-avatar-img" />
              ) : (
                <div className="cbl-profile-avatar-fallback">{getInitials(shownName)}</div>
              )}
              <span
                className="position-absolute bottom-0 end-0 translate-middle-y badge rounded-pill bg-white text-primary border shadow-sm d-inline-flex align-items-center justify-content-center"
                style={{ width: 26, height: 26, marginBottom: '-10px', marginRight: '-4px' }}
              >
                <Camera size={13} />
              </span>
            </button>

            {avatarMenuOpen ? (
              <div
                className="position-absolute start-0 mt-2 bg-white border rounded-3 shadow-sm p-1"
                style={{ minWidth: 168, zIndex: 20 }}
                role="menu"
                aria-label="Profile photo actions"
              >
                <button
                  type="button"
                  role="menuitem"
                  className="btn btn-sm btn-link text-decoration-none text-dark w-100 text-start d-flex align-items-center gap-2 px-2 py-2 rounded-2"
                  onClick={() => {
                    setAvatarMenuOpen(false);
                    fileInputRef.current?.click();
                  }}
                  disabled={avatarBusy}
                >
                  <Camera size={14} className="text-primary" />
                  <span>{avatarSrc ? 'Update Photo' : 'Upload Photo'}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="btn btn-sm btn-link text-decoration-none text-danger w-100 text-start d-flex align-items-center gap-2 px-2 py-2 rounded-2"
                  onClick={() => {
                    setAvatarMenuOpen(false);
                    handleRemoveAvatar();
                  }}
                  disabled={!avatarSrc || avatarBusy}
                >
                  <Trash2 size={14} />
                  <span>Remove Photo</span>
                </button>
              </div>
            ) : null}

            <input
              ref={fileInputRef}
              type="file"
              accept=".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"
              className="d-none"
              onChange={handleAvatarSelected}
              aria-label="Upload profile photo"
            />
          </div>

          <div className="cbl-profile-overview-info">
            <div className="d-flex flex-wrap align-items-center gap-2 mb-1">
              <h2 className="cbl-profile-name mb-0">{shownName}</h2>
              <span className="cbl-profile-status-pill is-active">
                {accountInfo?.account_status || 'Active'}
              </span>
              {accountInfo?.email_verified ? (
                <span className="cbl-profile-status-pill is-verified">
                  <BadgeCheck size={13} />
                  <span>Verified</span>
                </span>
              ) : null}
            </div>

            <div className="cbl-profile-subtitle">
              {professionalTitle || 'Team Member'}
              {organization ? ` · ${organization}` : ''}
            </div>

            <div className="cbl-profile-meta-row">
              <span className="cbl-profile-meta-item">
                <Mail size={14} />
                <span>{user?.email || profile?.email || '—'}</span>
              </span>
              {location ? (
                <span className="cbl-profile-meta-item">
                  <MapPin size={14} />
                  <span>{location}</span>
                </span>
              ) : null}
              <span className="cbl-profile-meta-item">
                <Clock size={14} />
                <span>Joined {formatDate(accountInfo?.created_at || profile?.created_at)}</span>
              </span>
            </div>

            {bio?.trim() ? (
              <p className="text-secondary small mb-0 mt-2" style={{ maxWidth: '64ch' }}>
                {bio.trim()}
              </p>
            ) : null}
          </div>
        </div>

        <div className="cbl-profile-completion-box">
          <div className="d-flex justify-content-between align-items-center mb-2">
            <span className="small fw-semibold">Profile Completion</span>
            <span className="cbl-profile-completion-pct">{completionPct}%</span>
          </div>
          <div
            className="cbl-profile-progress-track"
            role="progressbar"
            aria-valuenow={completionPct}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className="cbl-profile-progress-fill"
              style={{ width: `${Math.min(100, Math.max(0, completionPct))}%` }}
            />
          </div>
          <p className="text-secondary small mb-0 mt-2">
            {completionPct >= 100
              ? 'Your profile is complete.'
              : 'Add your photo, title, location, and bio to complete your profile.'}
          </p>
        </div>
      </section>

      {/* Main Content Shell */}
      <div className="cbl-profile-shell">
        <aside className="cbl-profile-nav" aria-label="Profile sections">
          {PROFILE_TABS.map((tab) => {
            const IconComp = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                className={`cbl-profile-nav-item ${active ? 'is-active' : ''}`}
                onClick={() => handleTabChange(tab.id)}
              >
                <IconComp size={16} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </aside>

        <section className="cbl-profile-panel">
          {activeTab === 'personal' ? (
            <div>
              <div className="cbl-profile-section-head">
                <h2 className="h5 fw-bold mb-1">Personal Information</h2>
                <p className="text-secondary small mb-0">
                  Update your name, contact details, role, and organization information.
                </p>
              </div>

              <form onSubmit={handleSavePersonal} className="row g-3 mt-1">
                <div className="col-12 col-md-6">
                  <label htmlFor="prof-fullname" className="form-label small fw-semibold">
                    Full Name
                  </label>
                  <input
                    ref={fullNameInputRef}
                    id="prof-fullname"
                    type="text"
                    className="form-control"
                    placeholder="Enter your full name"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    disabled={!isEditingPersonal}
                  />
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="prof-username" className="form-label small fw-semibold">
                    Username
                  </label>
                  <input
                    id="prof-username"
                    type="text"
                    className={`form-control${usernameError ? ' is-invalid' : ''}`}
                    placeholder="e.g. rohith25 (3–30 letters, numbers, _)"
                    value={username}
                    onChange={(e) => {
                      setUsername(e.target.value);
                      if (usernameError) setUsernameError('');
                    }}
                    disabled={!isEditingPersonal}
                  />
                  {usernameError ? (
                    <div className="invalid-feedback">{usernameError}</div>
                  ) : (
                    <div className="form-text">
                    </div>
                  )}
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="prof-email" className="form-label small fw-semibold">
                    Email Address
                  </label>
                  <input
                    id="prof-email"
                    type="email"
                    className="form-control"
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    disabled={!isEditingPersonal}
                  />
                  <div className="form-text">
                    Updating your email sends a verification link to the new address.
                  </div>
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="prof-phone" className="form-label small fw-semibold">
                    Phone Number
                  </label>
                  <div className="input-group">
                    <span className="input-group-text bg-transparent">
                      <Phone size={14} />
                    </span>
                    <input
                      id="prof-phone"
                      type="tel"
                      className="form-control"
                      placeholder="+1 (555) 000-0000"
                      value={phoneNumber}
                      onChange={(e) => setPhoneNumber(e.target.value)}
                      disabled={!isEditingPersonal}
                    />
                  </div>
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="prof-title" className="form-label small fw-semibold">
                    Professional Title
                  </label>
                  <input
                    id="prof-title"
                    type="text"
                    className="form-control"
                    placeholder="e.g. Security Operations Lead"
                    value={professionalTitle}
                    onChange={(e) => setProfessionalTitle(e.target.value)}
                    disabled={!isEditingPersonal}
                  />
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="prof-org" className="form-label small fw-semibold">
                    Organization / Company
                  </label>
                  <div className="input-group">
                    <span className="input-group-text bg-transparent">
                      <Building2 size={14} />
                    </span>
                    <input
                      id="prof-org"
                      type="text"
                      className="form-control"
                      placeholder="e.g. Acme Corporation"
                      value={organization}
                      onChange={(e) => setOrganization(e.target.value)}
                      disabled={!isEditingPersonal}
                    />
                  </div>
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="prof-location" className="form-label small fw-semibold">
                    Location
                  </label>
                  <div className="input-group">
                    <span className="input-group-text bg-transparent">
                      <MapPin size={14} />
                    </span>
                    <input
                      id="prof-location"
                      type="text"
                      className="form-control"
                      placeholder="City, Country"
                      value={location}
                      onChange={(e) => setLocation(e.target.value)}
                      disabled={!isEditingPersonal}
                    />
                  </div>
                </div>

                <div className="col-12">
                  <div className="d-flex justify-content-between align-items-center mb-1">
                    <label htmlFor="prof-bio" className="form-label small fw-semibold mb-0">
                      Professional Bio
                    </label>
                    <span className="text-secondary small">{bio.length}/500</span>
                  </div>
                  <textarea
                    id="prof-bio"
                    className="form-control"
                    rows={3}
                    maxLength={500}
                    placeholder="Share a brief summary of your role and focus areas..."
                    value={bio}
                    onChange={(e) => setBio(e.target.value)}
                    disabled={!isEditingPersonal}
                  />
                </div>

                <div className="col-12 d-flex justify-content-end gap-2 pt-3 border-top mt-4">
                  {isEditingPersonal ? (
                    <>
                      <button
                        type="button"
                        className="btn btn-outline-secondary btn-sm px-3 py-2 rounded-3"
                        onClick={handleCancelPersonalEdit}
                        disabled={saving}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="btn btn-outline-secondary btn-sm px-3 py-2 rounded-3"
                        onClick={handleResetPersonal}
                        disabled={saving}
                      >
                        Reset
                      </button>
                      <button
                        type="submit"
                        className="btn btn-primary btn-sm px-3 py-2 rounded-3 cbl-log-upload-btn"
                        disabled={saving}
                      >
                        {saving ? 'Saving...' : 'Save Profile'}
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-outline-primary btn-sm px-3 py-2 rounded-3"
                      onClick={() => {
                        setIsEditingPersonal(true);
                        setTimeout(() => fullNameInputRef.current?.focus(), 50);
                      }}
                    >
                      Edit Details
                    </button>
                  )}
                </div>
              </form>
            </div>
          ) : null}

          {activeTab === 'account' ? (
            <div>
              <div className="cbl-profile-section-head">
                <h2 className="h5 fw-bold mb-1">Account Information</h2>
                <p className="text-secondary small mb-0">
                  Read-only metadata and verification status for your Cyber Black LogX account.
                </p>
              </div>

              {loadingExtra ? (
                <div className="cbl-dash-skeleton mt-3" style={{ height: '140px' }} />
              ) : (
                <div className="cbl-profile-info-grid mt-3">
                  <div className="cbl-profile-info-item">
                    <div className="cbl-profile-info-label">Account Type</div>
                    <div className="cbl-profile-info-value">{accountTypeLabel}</div>
                  </div>
                  <div className="cbl-profile-info-item">
                    <div className="cbl-profile-info-label">Account Status</div>
                    <div className="cbl-profile-info-value">
                      {accountInfo?.account_status || 'Active'}
                    </div>
                  </div>
                  <div className="cbl-profile-info-item">
                    <div className="cbl-profile-info-label">Email Address</div>
                    <div className="cbl-profile-info-value">
                      {accountInfo?.email || user?.email || '—'}
                    </div>
                  </div>
                  <div className="cbl-profile-info-item">
                    <div className="cbl-profile-info-label">Email Verification</div>
                    <div className="d-flex align-items-center gap-2 mt-1">
                      <span
                        className={`cbl-profile-status-pill ${accountInfo?.email_verified ? 'is-verified' : 'is-pending'
                          }`}
                      >
                        {accountInfo?.email_verified ? 'Verified' : 'Unverified'}
                      </span>
                      {!accountInfo?.email_verified ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-link p-0 text-decoration-none d-inline-flex align-items-center gap-1"
                          onClick={async () => {
                            try {
                              await resendVerificationEmail();
                              setStatusMsg('Verification email sent.');
                            } catch (err) {
                              setErrorMsg(err?.message || 'Unable to resend verification email.');
                            }
                          }}
                        >
                          <MailCheck size={14} />
                          <span>Resend</span>
                        </button>
                      ) : null}
                    </div>
                  </div>
                  <div className="cbl-profile-info-item">
                    <div className="cbl-profile-info-label">Account Created</div>
                    <div className="cbl-profile-info-value">
                      {formatDate(accountInfo?.created_at)}
                    </div>
                  </div>
                  <div className="cbl-profile-info-item">
                    <div className="cbl-profile-info-label">Last Sign-In</div>
                    <div className="cbl-profile-info-value">
                      {formatDate(accountInfo?.last_sign_in_at)}
                    </div>
                  </div>
                  <div className="cbl-profile-info-item cbl-profile-info-item--full">
                    <div className="cbl-profile-info-label">Account Identifier</div>
                    <code className="small text-break">
                      {accountInfo?.user_id || user?.id || '—'}
                    </code>
                  </div>
                </div>
              )}
            </div>
          ) : null}

          {activeTab === 'security' ? (
            <div className="d-flex flex-column gap-4">
              <div>
                <div className="cbl-profile-section-head">
                  <div className="d-flex align-items-center gap-2 mb-1">
                    <KeyRound size={18} className="text-primary" />
                    <h2 className="h5 fw-bold mb-0">Change Password</h2>
                  </div>
                  <p className="text-secondary small mb-0">
                    Use a strong password with at least 8 characters, including letters and numbers.
                  </p>
                </div>

                <form onSubmit={handleChangePassword} className="row g-3 mt-1">
                  <div className="col-12">
                    <label htmlFor="sec-cur-pw" className="form-label small fw-semibold">
                      Current Password
                    </label>
                    <input
                      id="sec-cur-pw"
                      type="password"
                      className="form-control"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      autoComplete="current-password"
                      required
                    />
                  </div>
                  <div className="col-12 col-md-6">
                    <label htmlFor="sec-new-pw" className="form-label small fw-semibold">
                      New Password
                    </label>
                    <input
                      id="sec-new-pw"
                      type="password"
                      className="form-control"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      autoComplete="new-password"
                      required
                    />
                  </div>
                  <div className="col-12 col-md-6">
                    <label htmlFor="sec-conf-pw" className="form-label small fw-semibold">
                      Confirm New Password
                    </label>
                    <input
                      id="sec-conf-pw"
                      type="password"
                      className="form-control"
                      value={confirmNewPassword}
                      onChange={(e) => setConfirmNewPassword(e.target.value)}
                      autoComplete="new-password"
                      required
                    />
                  </div>
                  <div className="col-12 d-flex justify-content-end">
                    <button
                      type="submit"
                      className="btn btn-primary btn-sm px-3 py-2 rounded-3 cbl-log-upload-btn"
                      disabled={saving}
                    >
                      {saving ? 'Updating...' : 'Update Password'}
                    </button>
                  </div>
                </form>
              </div>

              <div className="pt-3 border-top">
                <div className="cbl-profile-section-head">
                  <h3 className="h6 fw-bold mb-1">Email Address &amp; Verification</h3>
                  <p className="text-secondary small mb-0">
                    Update your login email or resend your email verification link.
                  </p>
                </div>

                <form onSubmit={handleUpdateEmailSecurity} className="row g-2 align-items-end mt-1">
                  <div className="col-12 col-md-8">
                    <label htmlFor="sec-email-input" className="form-label small fw-semibold">
                      Account Email
                    </label>
                    <input
                      id="sec-email-input"
                      type="email"
                      className="form-control"
                      value={securityEmailInput}
                      onChange={(e) => setSecurityEmailInput(e.target.value)}
                      required
                    />
                  </div>
                  <div className="col-12 col-md-4 d-flex gap-2">
                    <button
                      type="submit"
                      className="btn btn-outline-primary btn-sm px-3 py-2 rounded-3 flex-grow-1"
                      disabled={emailSaving}
                    >
                      {emailSaving ? 'Sending...' : 'Update Email'}
                    </button>
                    {!accountInfo?.email_verified ? (
                      <button
                        type="button"
                        className="btn btn-outline-secondary btn-sm px-3 py-2 rounded-3"
                        onClick={async () => {
                          try {
                            await resendVerificationEmail();
                            setStatusMsg('Verification email sent.');
                          } catch (err) {
                            setErrorMsg(err?.message || 'Unable to resend verification email.');
                          }
                        }}
                      >
                        Verify
                      </button>
                    ) : null}
                  </div>
                </form>
              </div>

              <div className="pt-3 border-top">
                <div className="cbl-profile-section-head">
                  <h3 className="h6 fw-bold mb-1">Active Sessions</h3>
                  <p className="text-secondary small mb-0">
                    Current session is active
                    {session?.expires_at
                      ? ` and refreshes automatically (expires ${formatDate(
                        new Date(session.expires_at * 1000).toISOString()
                      )})`
                      : ''}
                    .
                  </p>
                </div>
                <div className="d-flex flex-wrap gap-2 mt-3">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary px-3 py-2 rounded-3"
                    disabled={sessionBusy}
                    onClick={async () => {
                      setSessionBusy(true);
                      setErrorMsg('');
                      setStatusMsg('');
                      try {
                        await signOutOtherSessions();
                        setStatusMsg('Signed out of all other active sessions.');
                      } catch (err) {
                        setErrorMsg(err?.message || 'Unable to sign out other sessions.');
                      } finally {
                        setSessionBusy(false);
                      }
                    }}
                  >
                    {sessionBusy ? 'Signing out...' : 'Sign Out of Other Sessions'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-danger d-inline-flex align-items-center gap-2 px-3 py-2 rounded-3"
                    onClick={signOut}
                  >
                    <LogOut size={14} />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            </div>
          ) : null}

          {activeTab === 'activity' ? (
            <div>
              <div className="cbl-profile-section-head">
                <h2 className="h5 fw-bold mb-1">Recent Activity</h2>
                <p className="text-secondary small mb-0">
                  Recent account changes, sign-in events, and profile updates.
                </p>
              </div>

              {loadingExtra ? (
                <div className="cbl-dash-skeleton mt-3" style={{ height: '160px' }} />
              ) : activityLogs.length === 0 ? (
                <div className="cbl-profile-empty-state mt-3">
                  <Activity size={24} className="text-secondary mb-2" />
                  <div className="fw-semibold small">No recent activity recorded</div>
                  <p className="text-secondary small mb-0">
                    Account updates and sign-in events will appear here.
                  </p>
                </div>
              ) : (
                <ul className="cbl-profile-activity-list mt-3">
                  {activityLogs.map((log) => (
                    <li key={log.id} className="cbl-profile-activity-item">
                      <div>
                        <div className="fw-semibold small">{formatActionLabel(log.action)}</div>
                        <div className="text-secondary small text-capitalize">
                          {String(log.resource_type || 'account').replace(/_/g, ' ')}
                        </div>
                      </div>
                      <span className="text-secondary small text-nowrap">
                        {formatDate(log.created_at)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : null}

          {activeTab === 'preferences' ? (
            <div>
              <div className="cbl-profile-section-head">
                <h2 className="h5 fw-bold mb-1">Profile Preferences</h2>
                <p className="text-secondary small mb-0">
                  Personalize how your name and workspace preferences are displayed.
                </p>
              </div>

              <form onSubmit={handleSavePreferences} className="row g-3 mt-1">
                <div className="col-12 col-md-6">
                  <label htmlFor="pref-disp-name" className="form-label small fw-semibold">
                    Preferred Display Name
                  </label>
                  <input
                    id="pref-disp-name"
                    type="text"
                    className="form-control"
                    value={prefDisplayName}
                    onChange={(e) => setPrefDisplayName(e.target.value)}
                  />
                </div>

                <div className="col-12 col-md-6">
                  <label htmlFor="pref-density" className="form-label small fw-semibold">
                    Display Density
                  </label>
                  <select
                    id="pref-density"
                    className="form-select"
                    value={dashboardDensity}
                    onChange={(e) => setDashboardDensity(e.target.value)}
                  >
                    <option value="comfortable">Comfortable</option>
                    <option value="compact">Compact</option>
                  </select>
                </div>

                <div className="col-12">
                  <div className="cbl-settings-row">
                    <div>
                      <div className="fw-semibold small">Email Notifications</div>
                      <div className="text-secondary small">
                        Receive important account and alert notifications via email.
                      </div>
                    </div>
                    <div className="form-check form-switch m-0">
                      <input
                        id="pref-email-alerts"
                        type="checkbox"
                        className="form-check-input"
                        checked={emailAlerts}
                        onChange={(e) => setEmailAlerts(e.target.checked)}
                      />
                    </div>
                  </div>
                </div>

                <div className="col-12 d-flex justify-content-end pt-3 border-top mt-2">
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm px-3 py-2 rounded-3 cbl-log-upload-btn"
                    disabled={saving}
                  >
                    {saving ? 'Saving...' : 'Save Preferences'}
                  </button>
                </div>
              </form>
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}

export default ProfilePage;
