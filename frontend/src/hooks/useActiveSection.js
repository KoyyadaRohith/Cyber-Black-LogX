import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';

const SECTION_IDS = ['home', 'about', 'features', 'how-it-works', 'support'];
const LANDING_PATHS = new Set(['/', '/about', '/features', '/how-it-works', '/support']);

export function useActiveSection() {
  const location = useLocation();
  const [activeSection, setActiveSection] = useState('home');
  const isLandingRoute = LANDING_PATHS.has(location.pathname);

  useEffect(() => {
    if (!isLandingRoute) {
      setActiveSection('');
      return undefined;
    }

    const elements = SECTION_IDS.map((id) => document.getElementById(id)).filter(Boolean);
    if (!elements.length) return undefined;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        if (visible.length > 0) {
          setActiveSection(visible[0].target.id);
        }
      },
      {
        rootMargin: '-15% 0px -45% 0px',
        threshold: [0.15, 0.4, 0.65],
      }
    );

    elements.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [isLandingRoute, location.pathname]);

  return { activeSection, isLandingRoute };
}

export default useActiveSection;
