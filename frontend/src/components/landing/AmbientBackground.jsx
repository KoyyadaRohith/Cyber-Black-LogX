function AmbientBackground({ variant = 'hero' }) {
  return (
    <div className={`cbl-bg-stage cbl-bg-stage--${variant}`} aria-hidden="true">
      <div className={`cbl-bg-gradient cbl-bg-gradient--${variant}`} />
      <div className={`cbl-bg-blob cbl-bg-blob--a cbl-bg-blob--${variant}-a`} />
      <div className={`cbl-bg-blob cbl-bg-blob--b cbl-bg-blob--${variant}-b`} />

      <div className="cbl-bg-wave" style={{ inset: 0, bottom: 0, left: '-4%', right: '-4%' }}>
        <svg
          viewBox="0 0 1440 900"
          preserveAspectRatio="none"
          className="cbl-bg-wave-svg"
          style={{ width: '108%', height: '100%' }}
        >
          <defs>
            <linearGradient id={`cblLandTop-${variant}`} x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#DDD6FE" stopOpacity="0.42" />
              <stop offset="55%" stopColor="#A5B4FC" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#93C5FD" stopOpacity="0.14" />
            </linearGradient>

            <linearGradient id={`cblLandMid-${variant}`} x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#C4B5FD" stopOpacity="0.24" />
              <stop offset="50%" stopColor="#818CF8" stopOpacity="0.2" />
              <stop offset="100%" stopColor="#93C5FD" stopOpacity="0.3" />
            </linearGradient>

            <linearGradient id={`cblLandBot-${variant}`} x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#A5B4FC" stopOpacity="0.34" />
              <stop offset="55%" stopColor="#7DD3FC" stopOpacity="0.36" />
              <stop offset="100%" stopColor="#C4B5FD" stopOpacity="0.32" />
            </linearGradient>

            <linearGradient id={`cblLandEdgeCyan-${variant}`} x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#A5B4FC" stopOpacity="0.35" />
              <stop offset="45%" stopColor="#FFFFFF" stopOpacity="0.92" />
              <stop offset="80%" stopColor="#67E8F9" stopOpacity="0.88" />
              <stop offset="100%" stopColor="#38BDF8" stopOpacity="0.55" />
            </linearGradient>

            <linearGradient id={`cblLandEdgeViolet-${variant}`} x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.85" />
              <stop offset="50%" stopColor="#C4B5FD" stopOpacity="0.8" />
              <stop offset="100%" stopColor="#7DD3FC" stopOpacity="0.45" />
            </linearGradient>
          </defs>

          {/* Upper-left sweeping lavender ribbon */}
          <path
            fill={`url(#cblLandTop-${variant})`}
            d="M-60,240 C170,170 350,20 580,-40 L-60,-40 Z"
          />
          <path
            fill="none"
            stroke={`url(#cblLandEdgeViolet-${variant})`}
            strokeWidth="2.4"
            filter={`url(#cblLandGlow-${variant})`}
            d="M-60,240 C170,170 350,20 580,-40"
          />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="3.2"
            opacity="0.85"
            className="cbl-neon-pulse-line--slow"
            filter={`url(#cblLandGlow-${variant})`}
            d="M-60,240 C170,170 350,20 580,-40"
          />

          {/* Mid-canvas diagonal wave with glowing cyan-white edge */}
          <path
            fill={`url(#cblLandMid-${variant})`}
            d="M-60,570 C240,700 580,470 960,530 C1210,570 1370,480 1500,410 L1500,940 L-60,940 Z"
          />
          <path
            fill="none"
            stroke={`url(#cblLandEdgeCyan-${variant})`}
            strokeWidth="2.2"
            opacity="0.78"
            d="M-60,570 C240,700 580,470 960,530 C1210,570 1370,480 1500,410"
          />
          <path
            fill="none"
            stroke="#67E8F9"
            strokeWidth="3.4"
            opacity="0.92"
            className="cbl-neon-pulse-line"
            d="M-60,570 C240,700 580,470 960,530 C1210,570 1370,480 1500,410"
          />

          {/* Lower-left cyan-lavender arc */}
          <path
            fill={`url(#cblLandBot-${variant})`}
            d="M-60,740 C200,665 440,795 740,940 L-60,940 Z"
          />
          <path
            fill="none"
            stroke={`url(#cblLandEdgeCyan-${variant})`}
            strokeWidth="2.6"
            d="M-60,740 C200,665 440,795 740,940"
          />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="3.2"
            opacity="0.9"
            className="cbl-neon-pulse-line--slow"
            d="M-60,740 C200,665 440,795 740,940"
          />

          {/* Lower-right neon cyan-white wave */}
          <path
            fill={`url(#cblLandBot-${variant})`}
            d="M520,940 C850,765 1160,710 1500,575 L1500,940 Z"
          />
          <path
            fill="none"
            stroke={`url(#cblLandEdgeCyan-${variant})`}
            strokeWidth="2.8"
            d="M520,940 C850,765 1160,710 1500,575"
          />
          <path
            fill="none"
            stroke="#67E8F9"
            strokeWidth="3.6"
            opacity="0.95"
            className="cbl-neon-pulse-line"
            d="M520,940 C850,765 1160,710 1500,575"
          />
        </svg>
      </div>
    </div>
  );
}

export default AmbientBackground;
