import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  Bell,
  CheckCircle2,
  Database,
  Download,
  Info,
  KeyRound,
  LogOut,
  Palette,
  RefreshCw,
  RotateCcw,
  Save,
  Settings as SettingsIcon,
  Shield,
  Sliders,
  Trash2,
} from 'lucide-react';
import { useSettings } from '../context/SettingsContext';
import { useAuth } from '../hooks/useAuth';
import {
  deleteAccountApi,
  fetchProfile,
  fetchProfileActivityApi,
  fetchProjectInfo,
  fetchSettingsApi,
} from '../services/api';

const TABS = [
  { id: 'general', label: 'General', icon: SettingsIcon },
  { id: 'appearance', label: 'Appearance', icon: Palette },
  { id: 'notifications', label: 'Notifications', icon: Bell },
  { id: 'security', label: 'Security', icon: Shield },
  { id: 'application', label: 'Application', icon: Sliders },
  { id: 'privacy', label: 'Data & Privacy', icon: Database },
  { id: 'about', label: 'About', icon: Info },
];

const TIMEZONE_OPTIONS = [
  'UTC',
  'Asia/Kolkata',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
  'Asia/Tokyo',
  'Asia/Singapore',
  'Australia/Sydney',
];

const DATE_FORMAT_OPTIONS = ['YYYY-MM-DD', 'DD/MM/YYYY', 'MM/DD/YYYY'];

const LANDING_PAGE_OPTIONS = [
  { value: '/dashboard', label: 'Dashboard' },
  { value: '/log-analysis', label: 'Log Analysis' },
  { value: '/threat-detection', label: 'Threat Detection' },
  { value: '/risk-assessment', label: 'Risk Assessment' },
  { value: '/recommendations', label: 'Recommendations' },
  { value: '/incidents', label: 'Incident Management' },
  { value: '/reports', label: 'Reports' },
  { value: '/profile', label: 'Profile' },
];

const NOTIFICATION_TOGGLES = [
  {
    key: 'email_notifications',
    title: 'Email Notifications',
    description: 'Receive important account and alert summaries via email.',
  },
  {
    key: 'in_app_enabled',
    title: 'In-App Notifications',
    description: 'Show notification badges and alerts inside the application.',
  },
  {
    key: 'security_alerts',
    title: 'Important Updates & Alerts',
    description: 'Notify when new high-priority events are detected.',
  },
  {
    key: 'critical_severity',
    title: 'Critical Priority Alerts',
    description: 'Highlight critical-priority items requiring immediate review.',
  },
  {
    key: 'high_severity',
    title: 'High Priority Alerts',
    description: 'Highlight high-priority items in your notification feed.',
  },
  {
    key: 'incident_updates',
    title: 'Incident Updates',
    description: 'Notify when incidents are created or change status.',
  },
  {
    key: 'recommendation_updates',
    title: 'Recommendation Updates',
    description: 'Notify when new action recommendations are generated.',
  },
  {
    key: 'report_notifications',
    title: 'Report Generation',
    description: 'Notify when scheduled or manual reports finish generating.',
  },
  {
    key: 'account_activity',
    title: 'Account Activity Notifications',
    description: 'Notify on sign-ins, password changes, and profile updates.',
  },
];

function SettingsPage() {
  const {
    user,
    session,
    changePasswordWithVerification,
    signOutOtherSessions,
    signOut,
  } = useAuth();
  const navigate = useNavigate();
  const { settings, loading, updateSection, resetSettings, formatDateTime } = useSettings();

  const [activeTab, setActiveTab] = useState('general');
  const [draft, setDraft] = useState(settings);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  // Security tab state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [pwSaving, setPwSaving] = useState(false);
  const [sessionBusy, setSessionBusy] = useState(false);

  // Data & Privacy state
  const [exporting, setExporting] = useState(false);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [deletingAccount, setDeletingAccount] = useState(false);

  // About tab state
  const [projectInfo, setProjectInfo] = useState(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  useEffect(() => {
    let active = true;
    fetchProjectInfo()
      .then((info) => {
        if (active) setProjectInfo(info);
      })
      .catch(() => {
        // Optional metadata; fallback labels remain visible.
      });
    return () => {
      active = false;
    };
  }, []);

  const handleTabChange = (tabId) => {
    setActiveTab(tabId);
    setStatusMsg('');
    setErrorMsg('');
  };

  const updateDraftField = (section, field, value) => {
    setStatusMsg('');
    setErrorMsg('');
    setDraft((prev) => ({
      ...prev,
      [section]: {
        ...(prev[section] || {}),
        [field]: value,
      },
    }));
  };

  const handleSaveSection = async (section) => {
    setSaving(true);
    setStatusMsg('');
    setErrorMsg('');
    try {
      await updateSection(section, draft[section]);
      setStatusMsg('Settings saved successfully.');
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to save settings.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async (section = null) => {
    setResetting(true);
    setStatusMsg('');
    setErrorMsg('');
    try {
      await resetSettings(section);
      setStatusMsg(
        section
          ? `${section.charAt(0).toUpperCase() + section.slice(1)} settings reset to defaults.`
          : 'All settings reset to defaults.'
      );
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'Unable to reset settings.'
      );
    } finally {
      setResetting(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    if (pwSaving) return;
    setStatusMsg('');
    setErrorMsg('');

    if (!currentPassword) {
      setErrorMsg('Current password is required.');
      return;
    }
    if (newPassword.length < 8 || !/[A-Za-z]/.test(newPassword) || !/\d/.test(newPassword)) {
      setErrorMsg('New password must be at least 8 characters and include a letter and a number.');
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setErrorMsg('New passwords do not match.');
      return;
    }

    setPwSaving(true);
    try {
      await changePasswordWithVerification(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      setStatusMsg('Password updated successfully.');
    } catch (err) {
      setErrorMsg(err?.message || 'Unable to update password.');
    } finally {
      setPwSaving(false);
    }
  };

  const handleExportAccountData = async () => {
    if (exporting) return;
    setExporting(true);
    setStatusMsg('');
    setErrorMsg('');
    try {
      const [profRes, settingsRes, activityRes] = await Promise.all([
        fetchProfile(),
        fetchSettingsApi(),
        fetchProfileActivityApi(50),
      ]);
      const exportPayload = {
        exported_at: new Date().toISOString(),
        account: {
          id: user?.id || null,
          email: user?.email || profRes?.profile?.email || null,
        },
        profile: profRes?.profile || null,
        settings: settingsRes?.settings || settings,
        recent_activity: activityRes?.activity || [],
      };
      const blob = new Blob([JSON.stringify(exportPayload, null, 2)], {
        type: 'application/json',
      });
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `cyber-black-logx-account-export-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.URL.revokeObjectURL(url);
      setStatusMsg('Account data exported.');
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail || err?.message || 'Unable to export account data.'
      );
    } finally {
      setExporting(false);
    }
  };

  const handleDeleteAccount = async (e) => {
    e.preventDefault();
    if (deletingAccount) return;
    setStatusMsg('');
    setErrorMsg('');

    if (deleteConfirmText.trim() !== 'DELETE') {
      setErrorMsg('Please type DELETE to confirm permanent account deletion.');
      return;
    }

    setDeletingAccount(true);
    try {
      await deleteAccountApi('DELETE');
      await signOut();
      navigate('/login', { replace: true });
    } catch (err) {
      setErrorMsg(
        err?.response?.data?.detail || err?.message || 'Unable to delete account.'
      );
    } finally {
      setDeletingAccount(false);
    }
  };

  const handleSignOut = async () => {
    await signOut();
    navigate('/login', { replace: true });
  };

  const isPersistedTab = ['general', 'appearance', 'notifications', 'application'].includes(
    activeTab
  );

  const authProvider = user?.app_metadata?.provider || 'email';
  const lastSignIn = user?.last_sign_in_at ? formatDateTime(user.last_sign_in_at) : '—';

  return (
    <div className="cbl-settings-page">
      <div className="cbl-settings-header mb-4">
        <div>
          <h1 className="cbl-dash-welcome-title mb-1">Settings</h1>
          <p className="cbl-dash-welcome-sub mb-0">
            Configure your workspace preferences, appearance, notifications, and account security.
          </p>
        </div>
        {isPersistedTab ? (
          <button
            type="button"
            className="btn btn-primary btn-sm d-inline-flex align-items-center gap-2 px-3 py-2 rounded-3 cbl-log-upload-btn"
            onClick={() => handleSaveSection(activeTab)}
            disabled={saving || resetting || loading}
          >
            <Save size={14} />
            <span>{saving ? 'Saving...' : 'Save Changes'}</span>
          </button>
        ) : null}
      </div>

      {statusMsg ? (
        <div
          className="alert alert-success d-flex align-items-center gap-2 rounded-4 mb-3 small"
          role="status"
        >
          <CheckCircle2 size={16} />
          <span>{statusMsg}</span>
        </div>
      ) : null}

      {errorMsg ? (
        <div
          className="alert alert-danger d-flex align-items-center gap-2 rounded-4 mb-3 small"
          role="alert"
        >
          <AlertCircle size={16} />
          <span>{errorMsg}</span>
        </div>
      ) : null}

      <div className="cbl-settings-shell">
        <aside className="cbl-settings-nav" aria-label="Settings sections">
          {TABS.map((tab) => {
            const IconComp = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                className={`cbl-settings-nav-item ${active ? 'is-active' : ''}`}
                onClick={() => handleTabChange(tab.id)}
              >
                <IconComp size={16} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </aside>

        <section className="cbl-settings-panel">
          {loading ? (
            <div className="d-flex align-items-center gap-2 text-secondary py-5 justify-content-center">
              <RefreshCw size={16} className="cbl-spin" />
              <span>Loading settings...</span>
            </div>
          ) : null}

          {!loading && activeTab === 'general' ? (
            <div>
              <div className="cbl-settings-section-head">
                <h2 className="h5 fw-bold mb-1">General</h2>
                <p className="text-secondary small mb-0">
                  Language, regional formatting, and default workspace navigation preferences.
                </p>
              </div>

              <div className="row g-3 mt-1">
                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-language">
                    Language
                  </label>
                  <select
                    id="settings-language"
                    className="form-select"
                    value={draft.general?.language || 'en'}
                    onChange={(e) => updateDraftField('general', 'language', e.target.value)}
                  >
                    <option value="en">English (en)</option>
                  </select>
                </div>

                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-timezone">
                    Timezone
                  </label>
                  <select
                    id="settings-timezone"
                    className="form-select"
                    value={draft.general?.timezone || 'UTC'}
                    onChange={(e) => updateDraftField('general', 'timezone', e.target.value)}
                  >
                    {TIMEZONE_OPTIONS.map((tz) => (
                      <option key={tz} value={tz}>
                        {tz}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-date-format">
                    Date Format
                  </label>
                  <select
                    id="settings-date-format"
                    className="form-select"
                    value={draft.general?.date_format || 'YYYY-MM-DD'}
                    onChange={(e) => updateDraftField('general', 'date_format', e.target.value)}
                  >
                    {DATE_FORMAT_OPTIONS.map((fmt) => (
                      <option key={fmt} value={fmt}>
                        {fmt}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-time-format">
                    Time Format
                  </label>
                  <select
                    id="settings-time-format"
                    className="form-select"
                    value={draft.general?.time_format || '24h'}
                    onChange={(e) => updateDraftField('general', 'time_format', e.target.value)}
                  >
                    <option value="24h">24-hour (14:30)</option>
                    <option value="12h">12-hour (02:30 PM)</option>
                  </select>
                </div>

                <div className="col-12">
                  <label className="form-label small fw-semibold" htmlFor="settings-landing-page">
                    Default Landing Page
                  </label>
                  <select
                    id="settings-landing-page"
                    className="form-select"
                    value={draft.general?.default_landing_page || '/dashboard'}
                    onChange={(e) =>
                      updateDraftField('general', 'default_landing_page', e.target.value)
                    }
                  >
                    {LANDING_PAGE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label} ({opt.value})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          ) : null}

          {!loading && activeTab === 'appearance' ? (
            <div>
              <div className="cbl-settings-section-head">
                <h2 className="h5 fw-bold mb-1">Appearance</h2>
                <p className="text-secondary small mb-0">
                  Choose your layout density and motion preferences.
                </p>
              </div>

              <div className="row g-3 mt-2 mb-3">
                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-density">
                    Interface Density
                  </label>
                  <select
                    id="settings-density"
                    className="form-select"
                    value={draft.appearance?.density || 'comfortable'}
                    onChange={(e) => updateDraftField('appearance', 'density', e.target.value)}
                  >
                    <option value="comfortable">Comfortable</option>
                    <option value="compact">Compact</option>
                  </select>
                </div>
              </div>

              <div className="cbl-settings-row">
                <div>
                  <div className="fw-semibold small">Reduced Motion</div>
                  <div className="text-secondary small">
                    Minimize transitions and interface animations.
                  </div>
                </div>
                <div className="form-check form-switch m-0">
                  <input
                    className="form-check-input"
                    type="checkbox"
                    id="settings-reduced-motion"
                    checked={Boolean(draft.appearance?.reduced_motion)}
                    onChange={(e) =>
                      updateDraftField('appearance', 'reduced_motion', e.target.checked)
                    }
                  />
                </div>
              </div>

              <div className="cbl-settings-row">
                <div>
                  <div className="fw-semibold small">Collapse Sidebar by Default</div>
                  <div className="text-secondary small">
                    Keep the desktop navigation sidebar collapsed to icon-only mode.
                  </div>
                </div>
                <div className="form-check form-switch m-0">
                  <input
                    className="form-check-input"
                    type="checkbox"
                    id="settings-sidebar-collapsed"
                    checked={Boolean(draft.appearance?.sidebar_collapsed)}
                    onChange={(e) =>
                      updateDraftField('appearance', 'sidebar_collapsed', e.target.checked)
                    }
                  />
                </div>
              </div>
            </div>
          ) : null}

          {!loading && activeTab === 'notifications' ? (
            <div>
              <div className="cbl-settings-section-head">
                <h2 className="h5 fw-bold mb-1">Notifications</h2>
                <p className="text-secondary small mb-0">
                  Manage email, in-app, update, and account activity notification preferences.
                </p>
              </div>

              <div className="mt-2">
                {NOTIFICATION_TOGGLES.map((item) => (
                  <div key={item.key} className="cbl-settings-row">
                    <div>
                      <div className="fw-semibold small">{item.title}</div>
                      <div className="text-secondary small">{item.description}</div>
                    </div>
                    <div className="form-check form-switch m-0">
                      <input
                        className="form-check-input"
                        type="checkbox"
                        id={`settings-notif-${item.key}`}
                        checked={Boolean(draft.notifications?.[item.key])}
                        onChange={(e) =>
                          updateDraftField('notifications', item.key, e.target.checked)
                        }
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {!loading && activeTab === 'security' ? (
            <div className="d-flex flex-column gap-4">
              <div>
                <div className="cbl-settings-section-head">
                  <div className="d-flex align-items-center gap-2 mb-1">
                    <KeyRound size={18} className="text-primary" />
                    <h2 className="h5 fw-bold mb-0">Change Password</h2>
                  </div>
                  <p className="text-secondary small mb-0">
                    Update your account password. Requires your current password for verification.
                  </p>
                </div>

                <form onSubmit={handleChangePassword} className="row g-3 mt-1">
                  <div className="col-12">
                    <label htmlFor="settings-cur-pw" className="form-label small fw-semibold">
                      Current Password
                    </label>
                    <input
                      id="settings-cur-pw"
                      type="password"
                      className="form-control"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      autoComplete="current-password"
                      required
                    />
                  </div>
                  <div className="col-md-6">
                    <label htmlFor="settings-new-pw" className="form-label small fw-semibold">
                      New Password
                    </label>
                    <input
                      id="settings-new-pw"
                      type="password"
                      className="form-control"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      autoComplete="new-password"
                      required
                    />
                  </div>
                  <div className="col-md-6">
                    <label htmlFor="settings-conf-pw" className="form-label small fw-semibold">
                      Confirm New Password
                    </label>
                    <input
                      id="settings-conf-pw"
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
                      disabled={pwSaving}
                    >
                      {pwSaving ? 'Updating...' : 'Update Password'}
                    </button>
                  </div>
                </form>
              </div>

              <div className="pt-3 border-top">
                <div className="cbl-settings-section-head">
                  <h3 className="h6 fw-bold mb-1">Authentication Preferences</h3>
                  <p className="text-secondary small mb-0">
                    Account authentication details and session status.
                  </p>
                </div>

                <div className="cbl-settings-row">
                  <div>
                    <div className="fw-semibold small">Account Email</div>
                    <div className="text-secondary small">{user?.email || '—'}</div>
                  </div>
                </div>
                <div className="cbl-settings-row">
                  <div>
                    <div className="fw-semibold small">Authentication Provider</div>
                    <div className="text-secondary small text-capitalize">{authProvider}</div>
                  </div>
                </div>
                <div className="cbl-settings-row">
                  <div>
                    <div className="fw-semibold small">Last Sign-In</div>
                    <div className="text-secondary small">{lastSignIn}</div>
                  </div>
                </div>
              </div>

              <div className="pt-3 border-top">
                <div className="cbl-settings-section-head">
                  <h3 className="h6 fw-bold mb-1">Session Management</h3>
                  <p className="text-secondary small mb-0">
                    Manage your current browser session
                    {session?.expires_at
                      ? ` (token expires ${formatDateTime(
                          new Date(session.expires_at * 1000).toISOString()
                        )})`
                      : ''}
                    .
                  </p>
                </div>

                <div className="d-flex flex-wrap gap-2 mt-3">
                  <button
                    type="button"
                    className="btn btn-outline-secondary btn-sm px-3 py-2 rounded-3"
                    disabled={sessionBusy}
                    onClick={async () => {
                      setSessionBusy(true);
                      setStatusMsg('');
                      setErrorMsg('');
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
                    className="btn btn-outline-danger btn-sm d-inline-flex align-items-center gap-2 px-3 py-2 rounded-3"
                    onClick={handleSignOut}
                  >
                    <LogOut size={14} />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            </div>
          ) : null}

          {!loading && activeTab === 'application' ? (
            <div>
              <div className="cbl-settings-section-head">
                <h2 className="h5 fw-bold mb-1">Application</h2>
                <p className="text-secondary small mb-0">
                  Default pagination, sorting, and report export preferences across modules.
                </p>
              </div>

              <div className="row g-3 mt-1">
                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-page-size">
                    Default Table Page Size
                  </label>
                  <select
                    id="settings-page-size"
                    className="form-select"
                    value={Number(draft.application?.table_page_size || 25)}
                    onChange={(e) =>
                      updateDraftField('application', 'table_page_size', Number(e.target.value))
                    }
                  >
                    <option value={5}>5 rows</option>
                    <option value={10}>10 rows</option>
                    <option value={20}>20 rows</option>
                    <option value={25}>25 rows</option>
                    <option value={50}>50 rows</option>
                  </select>
                </div>

                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-sort-order">
                    Default Sort Order
                  </label>
                  <select
                    id="settings-sort-order"
                    className="form-select"
                    value={draft.application?.default_sort_order || 'desc'}
                    onChange={(e) =>
                      updateDraftField('application', 'default_sort_order', e.target.value)
                    }
                  >
                    <option value="desc">Newest First (Descending)</option>
                    <option value="asc">Oldest First (Ascending)</option>
                  </select>
                </div>

                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-report-format">
                    Default Report Format
                  </label>
                  <select
                    id="settings-report-format"
                    className="form-select"
                    value={draft.application?.default_report_format || 'PDF'}
                    onChange={(e) =>
                      updateDraftField('application', 'default_report_format', e.target.value)
                    }
                  >
                    <option value="PDF">PDF</option>
                    <option value="CSV">CSV</option>
                  </select>
                </div>

                <div className="col-md-6">
                  <label className="form-label small fw-semibold" htmlFor="settings-report-range">
                    Default Report Date Range
                  </label>
                  <select
                    id="settings-report-range"
                    className="form-select"
                    value={draft.application?.default_report_range || '7d'}
                    onChange={(e) =>
                      updateDraftField('application', 'default_report_range', e.target.value)
                    }
                  >
                    <option value="24h">Last 24 Hours</option>
                    <option value="7d">Last 7 Days</option>
                    <option value="30d">Last 30 Days</option>
                  </select>
                </div>
              </div>
            </div>
          ) : null}

          {!loading && activeTab === 'privacy' ? (
            <div>
              <div className="cbl-settings-section-head">
                <h2 className="h5 fw-bold mb-1">Data &amp; Privacy</h2>
                <p className="text-secondary small mb-0">
                  Manage your personal data, export account records, or delete your account.
                </p>
              </div>

              <div className="cbl-settings-info-banner mt-3 mb-3">
                <div className="fw-semibold small mb-1">Data Isolation &amp; Privacy</div>
                <p className="text-secondary small mb-0">
                  Your profile, uploaded logs, alerts, incidents, reports, and preferences are
                  strictly scoped to your authenticated account using Row-Level Security (RLS).
                </p>
              </div>

              <div className="cbl-settings-row">
                <div>
                  <div className="fw-semibold small">Export Account Data</div>
                  <div className="text-secondary small">
                    Download a JSON copy of your profile, settings, and recent account activity.
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-outline-primary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
                  onClick={handleExportAccountData}
                  disabled={exporting}
                >
                  <Download size={14} />
                  <span>{exporting ? 'Exporting...' : 'Export JSON'}</span>
                </button>
              </div>

              <div className="cbl-settings-row">
                <div>
                  <div className="fw-semibold small">Reset All Preferences</div>
                  <div className="text-secondary small">
                    Restore General, Appearance, Notifications, and Application settings to
                    defaults.
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-outline-secondary btn-sm rounded-3"
                  onClick={() => handleReset(null)}
                  disabled={resetting}
                >
                  {resetting ? 'Resetting...' : 'Reset Preferences'}
                </button>
              </div>

              <div className="cbl-settings-danger-box mt-4">
                <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
                  <div>
                    <div className="fw-semibold small text-danger">Delete Account</div>
                    <div className="text-secondary small">
                      Permanently delete your account and all associated data. This cannot be
                      undone.
                    </div>
                  </div>
                  {!showDeleteConfirm ? (
                    <button
                      type="button"
                      className="btn btn-outline-danger btn-sm d-inline-flex align-items-center gap-2 rounded-3"
                      onClick={() => setShowDeleteConfirm(true)}
                    >
                      <Trash2 size={14} />
                      <span>Delete Account</span>
                    </button>
                  ) : null}
                </div>

                {showDeleteConfirm ? (
                  <form onSubmit={handleDeleteAccount} className="mt-3 pt-3 border-top">
                    <label
                      htmlFor="settings-delete-confirm"
                      className="form-label small fw-semibold"
                    >
                      Type <code>DELETE</code> to confirm permanent account deletion
                    </label>
                    <div className="d-flex flex-wrap gap-2">
                      <input
                        id="settings-delete-confirm"
                        type="text"
                        className="form-control form-control-sm"
                        style={{ maxWidth: '220px' }}
                        placeholder="DELETE"
                        value={deleteConfirmText}
                        onChange={(e) => setDeleteConfirmText(e.target.value)}
                      />
                      <button
                        type="submit"
                        className="btn btn-danger btn-sm rounded-3"
                        disabled={deletingAccount || deleteConfirmText.trim() !== 'DELETE'}
                      >
                        {deletingAccount ? 'Deleting...' : 'Confirm Delete'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-outline-secondary btn-sm rounded-3"
                        onClick={() => {
                          setShowDeleteConfirm(false);
                          setDeleteConfirmText('');
                        }}
                        disabled={deletingAccount}
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : null}
              </div>
            </div>
          ) : null}

          {!loading && activeTab === 'about' ? (
            <div>
              <div className="cbl-settings-section-head">
                <h2 className="h5 fw-bold mb-1">About Cyber Black LogX</h2>
                <p className="text-secondary small mb-0">
                  {projectInfo?.description ||
                    'Intelligent security log analysis, risk assessment, and incident recommendation platform.'}
                </p>
              </div>

              <div className="mt-2">
                <div className="cbl-settings-row">
                  <span className="fw-semibold small">Application Name</span>
                  <span className="small text-secondary">
                    {projectInfo?.name || 'Cyber Black LogX'}
                  </span>
                </div>
                <div className="cbl-settings-row">
                  <span className="fw-semibold small">Current Version</span>
                  <span className="small text-secondary">
                    {projectInfo?.version || 'v0.1.0'}
                  </span>
                </div>
                {projectInfo?.developer ? (
                  <div className="cbl-settings-row">
                    <span className="fw-semibold small">Developer</span>
                    <span className="small text-secondary">{projectInfo.developer}</span>
                  </div>
                ) : null}
                <div className="cbl-settings-row">
                  <span className="fw-semibold small">Architecture</span>
                  <span className="small text-secondary">
                    React + Vite, Python Flask REST API, Supabase PostgreSQL
                  </span>
                </div>
              </div>
            </div>
          ) : null}

          {!loading && isPersistedTab ? (
            <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-4 pt-3 border-top">
              <button
                type="button"
                className="btn btn-outline-secondary btn-sm d-inline-flex align-items-center gap-2 rounded-3"
                onClick={() => handleReset(activeTab)}
                disabled={saving || resetting}
              >
                <RotateCcw size={14} />
                <span>Reset {activeTab.charAt(0).toUpperCase() + activeTab.slice(1)}</span>
              </button>

              <button
                type="button"
                className="btn btn-primary btn-sm d-inline-flex align-items-center gap-2 rounded-3 cbl-log-upload-btn"
                onClick={() => handleSaveSection(activeTab)}
                disabled={saving || resetting}
              >
                <Save size={14} />
                <span>{saving ? 'Saving...' : 'Save Changes'}</span>
              </button>
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}

export default SettingsPage;
