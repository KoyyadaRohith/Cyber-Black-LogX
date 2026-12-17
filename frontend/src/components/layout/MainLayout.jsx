import { useLocation } from 'react-router-dom';
import Navbar from './Navbar';

const LANDING_PATHS = new Set(['/', '/about', '/features', '/how-it-works', '/support']);
const AUTH_PATHS = new Set(['/login', '/register', '/forgot-password', '/reset-password', '/auth/callback']);
const APP_SHELL_PATHS = new Set([
  '/dashboard',
  '/log-analysis',
  '/threat-detection',
  '/threat-intelligence',
  '/risk-assessment',
  '/recommendations',
  '/incidents',
  '/reports',
  '/profile',
  '/settings',
]);

function MainLayout({ children }) {
  const location = useLocation();
  const isLandingRoute = LANDING_PATHS.has(location.pathname);
  const isAuthRoute = AUTH_PATHS.has(location.pathname);
  const isAppShellRoute = APP_SHELL_PATHS.has(location.pathname);

  if (isAuthRoute || isAppShellRoute) {
    return <>{children}</>;
  }

  return (
    <div className="cbl-page-shell">
      <div className="cbl-ambient-layer" aria-hidden="true">
        <div className="cbl-mesh-orb cbl-mesh-orb--1" />
        <div className="cbl-mesh-orb cbl-mesh-orb--2" />
        <div className="cbl-mesh-orb cbl-mesh-orb--3" />
      </div>

      <Navbar />

      <main className={`cbl-content-layer cbl-main-with-fixed-nav flex-grow-1 ${isLandingRoute ? '' : 'py-4 py-lg-5'}`}>
        {isLandingRoute ? children : <div className="container">{children}</div>}
      </main>

      <footer
        className="cbl-content-layer border-top py-4"
        style={{
          borderColor: 'var(--cbl-border)',
          background: 'rgba(255, 255, 255, 0.85)',
          backdropFilter: 'blur(8px)',
        }}
      >
        <div className="container d-flex flex-wrap justify-content-between align-items-center gap-2 small text-secondary">
          <span className="fw-medium">
            Cyber Black LogX · Intelligent Security Operations Platform
          </span>
          <span>B.Tech CSE Project · Decision Tree &amp; Random Forest</span>
        </div>
      </footer>
    </div>
  );
}

export default MainLayout;
