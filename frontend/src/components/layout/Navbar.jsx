import { useEffect, useState } from 'react';
import { Menu, X } from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import brandLogo from '../../assets/cyber-black-logx-logo.png';
import { useActiveSection } from '../../hooks/useActiveSection';

const NAV_ITEMS = [
  { label: 'Home', sectionId: 'home', route: '/' },
  { label: 'About', sectionId: 'about', route: '/about' },
  { label: 'Features', sectionId: 'features', route: '/features' },
  { label: 'How It Works', sectionId: 'how-it-works', route: '/how-it-works' },
  { label: 'Support', sectionId: 'support', route: '/support' },
];

function Navbar() {
  const { activeSection, isLandingRoute } = useActiveSection();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const handleSectionNav = (item) => {
    setMobileOpen(false);
    if (isLandingRoute) {
      const target = document.getElementById(item.sectionId);
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        // Keep URL at '/' so refreshing always starts cleanly at Home
        window.history.replaceState(null, '', '/');
        return;
      }
    }
    navigate(item.route);
  };

  return (
    <header className={`cbl-navbar py-2 ${scrolled ? 'cbl-navbar--scrolled' : ''}`}>
      <div className="container">
        <div className="d-flex align-items-center justify-content-between gap-3">
          <button
            type="button"
            className="d-flex align-items-center border-0 bg-transparent p-0"
            aria-label="Cyber Black LogX Home"
            onClick={() => handleSectionNav(NAV_ITEMS[0])}
          >
            <img
              src={brandLogo}
              width={941}
              height={307}
              alt="Cyber Black LogX"
              style={{ height: '68px', width: 'auto', objectFit: 'contain', marginTop: '4px' }}
            />
          </button>

          <nav className="d-none d-lg-flex align-items-center gap-4" aria-label="Primary">
            {NAV_ITEMS.map((item) => {
              const isActive = isLandingRoute && activeSection === item.sectionId;
              return (
                <button
                  key={item.sectionId}
                  type="button"
                  onClick={() => handleSectionNav(item)}
                  className={`cbl-nav-link ${isActive ? 'active' : ''}`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="d-none d-lg-flex align-items-center gap-2">
            <Link to="/register" className="cbl-btn-outline cbl-btn-sm">
              Register
            </Link>
            <Link to="/login" className="cbl-btn-primary cbl-btn-sm">
              Login
            </Link>
          </div>

          <button
            type="button"
            className="btn d-lg-none p-2 border"
            aria-label="Toggle navigation menu"
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
          >
            {mobileOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </div>

        {mobileOpen && (
          <div className="d-lg-none pt-3 pb-2 border-top mt-3">
            <nav className="d-flex flex-column align-items-start gap-2 mb-3" aria-label="Mobile">
              {NAV_ITEMS.map((item) => {
                const isActive = isLandingRoute && activeSection === item.sectionId;
                return (
                  <button
                    key={item.sectionId}
                    type="button"
                    onClick={() => handleSectionNav(item)}
                    className={`cbl-nav-link py-1 ${isActive ? 'active' : ''}`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </nav>
            <div className="d-flex flex-wrap gap-2">
              <Link
                to="/register"
                className="cbl-btn-outline cbl-btn-sm"
                onClick={() => setMobileOpen(false)}
              >
                Register
              </Link>
              <Link
                to="/login"
                className="cbl-btn-primary cbl-btn-sm"
                onClick={() => setMobileOpen(false)}
              >
                Login
              </Link>
            </div>
          </div>
        )}
      </div>
    </header>
  );
}

export default Navbar;
