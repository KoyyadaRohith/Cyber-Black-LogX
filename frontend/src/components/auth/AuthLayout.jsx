function AuthLayout({ children, cardClassName = '' }) {
  return (
    <div className="cbl-auth-shell">
      <div className="cbl-auth-waves" aria-hidden="true">
        <svg
          viewBox="0 0 1440 900"
          preserveAspectRatio="none"
          className="cbl-auth-wave-svg"
        >
          <defs>
            <filter id="cblNeonGlow" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="5" result="blur1" />
              <feGaussianBlur stdDeviation="14" result="blur2" />
              <feMerge>
                <feMergeNode in="blur2" />
                <feMergeNode in="blur1" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>

            <linearGradient id="cblRefTopLeft" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#F5D0FE" stopOpacity="0.55" />
              <stop offset="55%" stopColor="#C4B5FD" stopOpacity="0.42" />
              <stop offset="100%" stopColor="#818CF8" stopOpacity="0.15" />
            </linearGradient>

            <linearGradient id="cblRefMidSweep" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#8B5CF6" stopOpacity="0.38" />
              <stop offset="50%" stopColor="#6366F1" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#60A5FA" stopOpacity="0.42" />
            </linearGradient>

            <linearGradient id="cblRefBotLeft" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.48" />
              <stop offset="60%" stopColor="#6366F1" stopOpacity="0.36" />
              <stop offset="100%" stopColor="#7C3AED" stopOpacity="0.45" />
            </linearGradient>

            <linearGradient id="cblRefBotRight" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#4F46E5" stopOpacity="0.32" />
              <stop offset="60%" stopColor="#38BDF8" stopOpacity="0.52" />
              <stop offset="100%" stopColor="#22D3EE" stopOpacity="0.55" />
            </linearGradient>

            <linearGradient id="cblEdgeWhiteLavender" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.92" />
              <stop offset="50%" stopColor="#E9D5FF" stopOpacity="0.88" />
              <stop offset="100%" stopColor="#BAE6FD" stopOpacity="0.4" />
            </linearGradient>

            <linearGradient id="cblEdgeNeonCyan" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#A5F3FC" stopOpacity="0.45" />
              <stop offset="45%" stopColor="#FFFFFF" stopOpacity="0.95" />
              <stop offset="80%" stopColor="#67E8F9" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#38BDF8" stopOpacity="0.7" />
            </linearGradient>
          </defs>

          {/* 1. Top-left sweeping lavender/pink ribbon curving up-right */}
          <path
            fill="url(#cblRefTopLeft)"
            d="M-60,255 C160,185 330,10 560,-40 L-60,-40 Z"
          />
          <path
            fill="none"
            stroke="url(#cblEdgeWhiteLavender)"
            strokeWidth="2.8"
            filter="url(#cblNeonGlow)"
            d="M-60,255 C160,185 330,10 560,-40"
          />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="3.6"
            opacity="0.95"
            className="cbl-neon-pulse-line--slow"
            filter="url(#cblNeonGlow)"
            d="M-60,255 C160,185 330,10 560,-40"
          />

          {/* 2. Secondary upper-left-to-right translucent ribbon */}
          <path
            fill="url(#cblRefTopLeft)"
            opacity="0.65"
            d="M-60,95 C260,275 680,10 1080,130 C1260,185 1380,145 1500,90 L1500,-40 L-60,-40 Z"
          />
          <path
            fill="none"
            stroke="url(#cblEdgeWhiteLavender)"
            strokeWidth="2"
            opacity="0.78"
            filter="url(#cblNeonGlow)"
            d="M-60,95 C260,275 680,10 1080,130 C1260,185 1380,145 1500,90"
          />

          {/* 3. Mid-canvas diagonal wave curving behind the glass card */}
          <path
            fill="url(#cblRefMidSweep)"
            d="M-60,540 C240,680 560,460 940,515 C1210,555 1360,470 1500,395 L1500,940 L-60,940 Z"
          />
          <path
            fill="none"
            stroke="url(#cblEdgeNeonCyan)"
            strokeWidth="2.4"
            opacity="0.82"
            filter="url(#cblNeonGlow)"
            d="M-60,540 C240,680 560,460 940,515 C1210,555 1360,470 1500,395"
          />
          <path
            fill="none"
            stroke="#67E8F9"
            strokeWidth="3.6"
            opacity="0.95"
            className="cbl-neon-pulse-line"
            filter="url(#cblNeonGlow)"
            d="M-60,540 C240,680 560,460 940,515 C1210,555 1360,470 1500,395"
          />

          {/* 4. Bottom-left bright cyan-blue arc */}
          <path
            fill="url(#cblRefBotLeft)"
            d="M-60,720 C190,645 430,775 720,940 L-60,940 Z"
          />
          <path
            fill="none"
            stroke="url(#cblEdgeNeonCyan)"
            strokeWidth="3.2"
            filter="url(#cblNeonGlow)"
            d="M-60,720 C190,645 430,775 720,940"
          />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="3.8"
            opacity="0.95"
            className="cbl-neon-pulse-line--slow"
            filter="url(#cblNeonGlow)"
            d="M-60,720 C190,645 430,775 720,940"
          />

          {/* 5. Bottom-right sweeping neon cyan-white wave */}
          <path
            fill="url(#cblRefBotRight)"
            d="M540,940 C860,760 1160,700 1500,560 L1500,940 Z"
          />
          <path
            fill="none"
            stroke="url(#cblEdgeNeonCyan)"
            strokeWidth="3.4"
            filter="url(#cblNeonGlow)"
            d="M540,940 C860,760 1160,700 1500,560"
          />
          <path
            fill="none"
            stroke="#67E8F9"
            strokeWidth="4"
            opacity="0.98"
            className="cbl-neon-pulse-line"
            filter="url(#cblNeonGlow)"
            d="M540,940 C860,760 1160,700 1500,560"
          />
        </svg>
      </div>

      <main className={`cbl-auth-glass-card ${cardClassName}`}>{children}</main>
    </div>
  );
}

export default AuthLayout;
