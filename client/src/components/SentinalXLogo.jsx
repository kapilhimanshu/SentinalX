import React, { useId } from 'react';

const SHIELD_PATH_512 =
  'M 258 60 L 387 131 C 387 228, 368 296, 256 368 C 144 296, 124 228, 124 131 Z';

/**
 * SentinalX Orange-Gem Brand Emblem with precision clockwise sparkling light
 * tracing the 512x512 shield contour.
 */
export default function SentinalXLogo({
  size = 40,
  sparkle = true,
  className = '',
  rounded = 'rounded-xl',
}) {
  const uid = useId().replace(/:/g, '');
  const trackId = `sxTrack_${uid}`;
  const blueGlowId = `sxBlue_${uid}`;
  const cyanGlowId = `sxCyan_${uid}`;
  const haloId = `sxHalo_${uid}`;
  const isCompact = size <= 48;

  return (
    <span
      style={{ width: size, height: size }}
      className={`relative inline-flex items-center justify-center shrink-0 overflow-hidden bg-gradient-to-br from-white via-[#eef7ff] to-[#d9efff] border border-[#00F0FF]/70 shadow-[0_0_18px_rgba(0,240,255,0.38)] p-0.5 ${rounded} ${className}`}
    >
      <span className="relative block w-full h-full">
        <img
          src="/sentinalx-logo.png?v=orange3"
          alt="SentinalX Logo"
          className="absolute inset-0 w-full h-full object-contain block"
        />
        {sparkle && (
          <svg
            viewBox="0 0 512 512"
            aria-hidden="true"
            className="absolute inset-0 w-full h-full pointer-events-none overflow-visible"
          >
            <defs>
              <path id={trackId} d={SHIELD_PATH_512} />
              {!isCompact && (
                <>
                  <filter id={blueGlowId} x="-40%" y="-40%" width="180%" height="180%">
                    <feGaussianBlur stdDeviation="8" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                  <filter id={cyanGlowId} x="-50%" y="-50%" width="200%" height="200%">
                    <feGaussianBlur stdDeviation="4.5" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                  <radialGradient id={haloId} cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#ffffff" stopOpacity="1" />
                    <stop offset="30%" stopColor="#00f0ff" stopOpacity="0.95" />
                    <stop offset="65%" stopColor="#ff8c1a" stopOpacity="0.4" />
                    <stop offset="100%" stopColor="#0066ff" stopOpacity="0" />
                  </radialGradient>
                </>
              )}
            </defs>

            <use
              href={`#${trackId}`}
              fill="none"
              stroke="#0066ff"
              strokeWidth={isCompact ? 30 : 18}
              strokeLinecap="round"
              filter={isCompact ? undefined : `url(#${blueGlowId})`}
              opacity="0.72"
              pathLength="100"
              strokeDasharray="24 76"
            >
              <animate
                attributeName="stroke-dashoffset"
                from="24"
                to="-76"
                dur="3.2s"
                repeatCount="indefinite"
              />
            </use>
            <use
              href={`#${trackId}`}
              fill="none"
              stroke="#00f0ff"
              strokeWidth={isCompact ? 15 : 9}
              strokeLinecap="round"
              filter={isCompact ? undefined : `url(#${cyanGlowId})`}
              opacity="0.95"
              pathLength="100"
              strokeDasharray="17 83"
            >
              <animate
                attributeName="stroke-dashoffset"
                from="17"
                to="-83"
                dur="3.2s"
                repeatCount="indefinite"
              />
            </use>
            {isCompact ? (
              <circle r="24" fill="#ffffff">
                <animateMotion dur="3.2s" repeatCount="indefinite">
                  <mpath href={`#${trackId}`} />
                </animateMotion>
              </circle>
            ) : (
              <>
                <use
                  href={`#${trackId}`}
                  fill="none"
                  stroke="#ffffff"
                  strokeWidth="3.6"
                  strokeLinecap="round"
                  pathLength="100"
                  strokeDasharray="9 91"
                >
                  <animate
                    attributeName="stroke-dashoffset"
                    from="9"
                    to="-91"
                    dur="3.2s"
                    repeatCount="indefinite"
                  />
                </use>
                <g>
                  <circle r="34" fill={`url(#${haloId})`}>
                    <animate attributeName="r" values="26;36;26" dur="0.7s" repeatCount="indefinite" />
                  </circle>
                  <g>
                    <path
                      d="M 0 -29 L 4.5 -4.5 L 29 0 L 4.5 4.5 L 0 29 L -4.5 4.5 L -29 0 L -4.5 -4.5 Z"
                      fill="#ffffff"
                      filter={`url(#${cyanGlowId})`}
                    />
                    <animateTransform
                      attributeName="transform"
                      type="rotate"
                      from="0"
                      to="180"
                      dur="1.8s"
                      repeatCount="indefinite"
                    />
                  </g>
                  <animateMotion dur="3.2s" repeatCount="indefinite">
                    <mpath href={`#${trackId}`} />
                  </animateMotion>
                </g>
              </>
            )}
          </svg>
        )}
      </span>
    </span>
  );
}
