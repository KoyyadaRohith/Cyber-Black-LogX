import { createContext, useContext, useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Bell,
  ChevronDown,
  FileBarChart,
  FileSearch,
  Gauge,
  Globe,
  LayoutDashboard,
  Lightbulb,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings,
  ShieldAlert,
  User,
  X,
} from 'lucide-react';
import cyberBlackLogxLogo from '../../assets/cyber-black-logx-logo.png';
import { useLogSet } from '../../context/LogSetContext';
import { useSettings } from '../../context/SettingsContext';
import { useAuth } from '../../hooks/useAuth';
import { useAuthenticatedAvatarUrl } from '../../hooks/useAuthenticatedAvatarUrl';

const DashboardShellContext = createContext({
  searchQuery: '',
  setSearchQuery: () => {},
  pendingAlertsCount: 0,
  setPendingAlertsCount: () => {},
});

export function useDashboardShell() {
  return useContext(DashboardShellContext);
}

const SIDEBAR_ITEMS = [
  { label: 'Dashboard', to: '/dashboard', icon: LayoutDashboard },
  { label: 'Log Analysis', to: '/log-analysis', icon: FileSearch },
  { label: 'Threat Detection', to: '/threat-detection', icon: ShieldAlert },
  { label: 'Threat Intelligence', to: '/threat-intelligence', icon: Globe },
  { label: 'Risk Assessment', to: '/risk-assessment', icon: Gauge },
  { label: 'Recommendations', to: '/recommendations', icon: Lightbulb },
  { label: 'Incident Management', to: '/incidents', icon: AlertTriangle },
  { label: 'Reports', to: '/reports', icon: FileBarChart },
  { label: 'Profile', to: '/profile', icon: User },
  { label: 'Settings', to: '/settings', icon: Settings },
];

function formatRoleLabel(role) {
  if (!role) return 'SOC Analyst';
  const normalized = String(role).trim().toLowerCase();
  if (normalized === 'analyst' || normalized === 'soc_analyst') return 'SOC Analyst';
  if (normalized === 'admin') return 'SOC Administrator';
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

function getInitials(name) {
  const parts = String(name || 'SA')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return 'SA';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function DashboardLayout({ children }) {
  const { logSets, activeLogSetId, setActiveLogSetId } = useLogSet();
  const { user, profile, signOut } = useAuth();
  const { settings } = useSettings();
  const navigate = useNavigate();
  const location = useLocation();

  const [searchQuery, setSearchQuery] = useState('');
  const [pendingAlertsCount, setPendingAlertsCount] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);

  const searchInputRef = useRef(null);
  const notificationsRef = useRef(null);
  const profileMenuRef = useRef(null);

  const displayName =
    profile?.full_name ||
    profile?.preferences?.preferred_display_name ||
    user?.user_metadata?.full_name ||
    profile?.username ||
    user?.email?.split('@')[0] ||
    'Security Analyst';
  const roleLabel = profile?.professional_title || formatRoleLabel(profile?.role);
  const rawAvatarUrl =
    profile?.profile_image ||
    profile?.avatar_url ||
    user?.user_metadata?.avatar_url ||
    user?.user_metadata?.picture ||
    '';
  const avatarUrl = useAuthenticatedAvatarUrl(rawAvatarUrl);
  const initials = getInitials(displayName);

  useEffect(() => {
    setMobileMenuOpen(false);
    setNotificationsOpen(false);
    setProfileMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const handleKeyDown = (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        searchInputRef.current?.focus();
      } else if (event.key === 'Escape') {
        setNotificationsOpen(false);
        setProfileMenuOpen(false);
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  useEffect(() => {
    const handleClickOutside = (event) => {
      if (
        notificationsRef.current &&
        !notificationsRef.current.contains(event.target)
      ) {
        setNotificationsOpen(false);
      }
      if (
        profileMenuRef.current &&
        !profileMenuRef.current.contains(event.target)
      ) {
        setProfileMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleSignOut = async () => {
    await signOut();
    navigate('/login', { replace: true });
  };

  const isCompactDensity = settings?.appearance?.density === 'compact';
  const isReducedMotion = Boolean(settings?.appearance?.reduced_motion);
  const isSidebarCollapsed = Boolean(settings?.appearance?.sidebar_collapsed);
  const inAppNotificationsEnabled = settings?.notifications?.in_app_enabled !== false;

  const handleToggleSidebarCollapse = async () => {
    try {
      await updateSection('appearance', { sidebar_collapsed: !isSidebarCollapsed });
    } catch {
      // Ignore transient errors on quick toggle
    }
  };

  return (
    <DashboardShellContext.Provider
      value={{
        searchQuery,
        setSearchQuery,
        pendingAlertsCount,
        setPendingAlertsCount,
      }}
    >
      <div
        className={`cbl-dash-shell${isCompactDensity ? ' cbl-density-compact' : ''}${isReducedMotion ? ' cbl-reduced-motion' : ''}`}
      >
        <div className="cbl-dash-bg-aura" aria-hidden="true" />

        {mobileMenuOpen ? (
          <div
            className="cbl-dash-backdrop"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
        ) : null}

        <aside
          className={`cbl-dash-sidebar${mobileMenuOpen ? ' is-open' : ''}${isSidebarCollapsed ? ' is-collapsed' : ''}`}
          aria-label="SOC Navigation"
        >
          <div className="cbl-dash-sidebar-header">
            <Link to="/dashboard" className="cbl-dash-brand-link">
              <img
                src={cyberBlackLogxLogo}
                alt="Cyber Black LogX"
                className="cbl-dash-brand-logo"
              />
            </Link>
            <button
              type="button"
              className="cbl-dash-collapse-btn d-none d-lg-inline-flex"
              onClick={handleToggleSidebarCollapse}
              aria-label={isSidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              title={isSidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {isSidebarCollapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
            </button>
            <button
              type="button"
              className="cbl-dash-mobile-close d-lg-none"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
            >
              <X size={18} />
            </button>
          </div>

          <nav className="cbl-dash-nav">
            {SIDEBAR_ITEMS.map((item) => {
              const IconComponent = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  title={isSidebarCollapsed ? item.label : undefined}
                  className={({ isActive }) =>
                    `cbl-dash-nav-item${isActive ? ' is-active' : ''}`
                  }
                >
                  <IconComponent size={18} className="cbl-dash-nav-icon" />
                  <span className="cbl-dash-nav-label">{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </aside>

        <div className="cbl-dash-main">
          <header className="cbl-dash-topbar">
            <div className="cbl-dash-topbar-left">
              <button
                type="button"
                className="cbl-dash-menu-btn d-lg-none"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Open navigation menu"
              >
                <Menu size={20} />
              </button>

              <div className="cbl-dash-search-wrap">
                <Search size={16} className="cbl-dash-search-icon" />
                <input
                  ref={searchInputRef}
                  type="search"
                  className="cbl-dash-search-input"
                  placeholder="Search logs, incidents, IPs..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  aria-label="Search logs, incidents, IPs"
                />
                <kbd className="cbl-dash-kbd">Ctrl + K</kbd>
              </div>
            </div>

            <div className="cbl-dash-topbar-right">
              <div className="d-none d-md-flex align-items-center me-2">
                <select
                  className="form-select form-select-sm"
                  style={{ maxWidth: '220px', fontSize: '0.82rem' }}
                  value={activeLogSetId}
                  onChange={(e) => setActiveLogSetId(e.target.value)}
                  aria-label="Active Log Set"
                  title="Scope investigation to a specific Log Set"
                >
                  <option value="">All Log Sets</option>
                  {logSets.map((ls) => (
                    <option key={ls.id} value={ls.id}>
                      {ls.name} ({ls.total_files || 0} {ls.total_files === 1 ? 'file' : 'files'})
                    </option>
                  ))}
                </select>
              </div>
              <div className="cbl-dash-popover-anchor" ref={notificationsRef}>
                <button
                  type="button"
                  className="cbl-dash-icon-btn"
                  onClick={() => {
                    setNotificationsOpen((prev) => !prev);
                    setProfileMenuOpen(false);
                  }}
                  aria-label="Security notifications"
                  aria-expanded={notificationsOpen}
                >
                  <Bell size={18} />
                  {inAppNotificationsEnabled && pendingAlertsCount > 0 ? (
                    <span className="cbl-dash-notif-badge">
                      {pendingAlertsCount > 99 ? '99+' : pendingAlertsCount}
                    </span>
                  ) : null}
                </button>

                {notificationsOpen ? (
                  <div className="cbl-dash-dropdown cbl-dash-notif-dropdown">
                    <div className="cbl-dash-dropdown-header">
                      Security Notifications
                    </div>
                    <div className="cbl-dash-dropdown-body">
                      {!inAppNotificationsEnabled ? (
                        <p className="mb-0 small text-secondary">
                          In-app notifications are currently muted in{' '}
                          <Link to="/settings">Settings</Link>.
                        </p>
                      ) : pendingAlertsCount > 0 ? (
                        <p className="mb-0 small text-secondary">
                          You have <strong>{pendingAlertsCount}</strong> pending
                          detection alert{pendingAlertsCount === 1 ? '' : 's'}{' '}
                          awaiting analyst review.
                        </p>
                      ) : (
                        <p className="mb-0 small text-secondary">
                          No unread security alerts right now.
                        </p>
                      )}
                    </div>
                  </div>
                ) : null}
              </div>

              <div className="cbl-dash-popover-anchor" ref={profileMenuRef}>
                <button
                  type="button"
                  className="cbl-dash-profile-trigger"
                  onClick={() => {
                    setProfileMenuOpen((prev) => !prev);
                    setNotificationsOpen(false);
                  }}
                  aria-expanded={profileMenuOpen}
                  aria-label="Analyst profile menu"
                >
                  {avatarUrl ? (
                    <img
                      src={avatarUrl}
                      alt={displayName}
                      className="cbl-dash-avatar-img"
                    />
                  ) : (
                    <span className="cbl-dash-avatar-initials">{initials}</span>
                  )}
                  <span className="cbl-dash-profile-meta">
                    <span className="cbl-dash-profile-name">{displayName}</span>
                    <span className="cbl-dash-profile-role">{roleLabel}</span>
                  </span>
                  <ChevronDown size={15} className="cbl-dash-profile-chevron" />
                </button>

                {profileMenuOpen ? (
                  <div className="cbl-dash-dropdown cbl-dash-profile-dropdown">
                    <Link to="/profile" className="cbl-dash-dropdown-item">
                      <User size={15} />
                      <span>My Profile</span>
                    </Link>
                    <Link to="/settings" className="cbl-dash-dropdown-item">
                      <Settings size={15} />
                      <span>Settings</span>
                    </Link>
                    <div className="cbl-dash-dropdown-divider" />
                    <button
                      type="button"
                      className="cbl-dash-dropdown-item is-danger"
                      onClick={handleSignOut}
                    >
                      <LogOut size={15} />
                      <span>Sign Out</span>
                    </button>
                  </div>
                ) : null}
              </div>
            </div>
          </header>

          <main className="cbl-dash-scroll-area">
            <div className="cbl-dash-content">{children}</div>
          </main>
        </div>
      </div>
    </DashboardShellContext.Provider>
  );
}

export default DashboardLayout;
