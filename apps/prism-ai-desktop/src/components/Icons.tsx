import React from 'react';

interface IconProps {
  size?: number;
  className?: string;
}

const baseProps = (size: number, className?: string): React.SVGProps<SVGSVGElement> => ({
  viewBox: '0 0 16 16',
  width: size,
  height: size,
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.5,
  strokeLinecap: 'round',
  strokeLinejoin: 'round',
  className,
  'aria-hidden': true,
});

export const IconPrism: React.FC<IconProps> = ({ size = 18, className }) => (
  <svg viewBox="0 0 20 20" width={size} height={size} fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinejoin="round" className={className} aria-hidden="true">
    <polygon points="10,2.5 17.5,15.5 2.5,15.5" />
    <line x1="10" y1="2.5" x2="10" y2="15.5" />
    <line x1="6.3" y1="9" x2="13.7" y2="9" />
  </svg>
);

export const IconLayers: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg {...baseProps(size, className)}>
    <polygon points="8 2 14 5.5 8 9 2 5.5 8 2" />
    <polyline points="2 9 8 12.5 14 9" />
    <polyline points="2 12 8 15 14 12" />
  </svg>
);

export const IconPlug: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg {...baseProps(size, className)}>
    <path d="M6 2v4M10 2v4M4 6h8v2a4 4 0 0 1-8 0V6zM8 12v2" />
  </svg>
);

export const IconDatabase: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg {...baseProps(size, className)}>
    <ellipse cx="8" cy="3.5" rx="5.5" ry="2" />
    <path d="M2.5 3.5v4.5c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2V3.5" />
    <path d="M2.5 8v4.5c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2V8" />
  </svg>
);

export const IconSync: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg {...baseProps(size, className)}>
    <polyline points="11 3 13.5 5.5 11 8" />
    <line x1="2.5" y1="5.5" x2="13.5" y2="5.5" />
    <polyline points="5 8 2.5 10.5 5 13" />
    <line x1="2.5" y1="10.5" x2="13.5" y2="10.5" />
  </svg>
);

export const IconSliders: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg {...baseProps(size, className)}>
    <line x1="2" y1="4" x2="14" y2="4" />
    <line x1="2" y1="8" x2="14" y2="8" />
    <line x1="2" y1="12" x2="14" y2="12" />
    <circle cx="5.5" cy="4" r="1.5" fill="var(--bg-mica-base)" />
    <circle cx="10.5" cy="8" r="1.5" fill="var(--bg-mica-base)" />
    <circle cx="7" cy="12" r="1.5" fill="var(--bg-mica-base)" />
  </svg>
);

export const IconSearch: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)}>
    <circle cx="7" cy="7" r="4.5" />
    <line x1="10.5" y1="10.5" x2="13.5" y2="13.5" />
  </svg>
);

export const IconLock: React.FC<IconProps> = ({ size = 12, className }) => (
  <svg {...baseProps(size, className)}>
    <rect x="3" y="7" width="10" height="7" rx="1.5" />
    <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
  </svg>
);

export const IconLink: React.FC<IconProps> = ({ size = 11, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.6}>
    <path d="M6.5 9.5l3-3M5 7L3.8 8.2a2.5 2.5 0 0 0 3.5 3.5L8.5 10.5M11 9l1.2-1.2a2.5 2.5 0 0 0-3.5-3.5L7.5 5.5" />
  </svg>
);

export const IconFolderLink: React.FC<IconProps> = ({ size = 11, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.6}>
    <path d="M2 4.5a1 1 0 0 1 1-1h3l1.5 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V4.5z" />
  </svg>
);

export const IconCopy: React.FC<IconProps> = ({ size = 12, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.6}>
    <rect x="5" y="5" width="8" height="8" rx="1" />
    <path d="M3 11V3h8" />
  </svg>
);

export const IconInfo: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)}>
    <circle cx="8" cy="8" r="6" />
    <line x1="8" y1="7" x2="8" y2="11" />
    <circle cx="8" cy="4.7" r="0.5" fill="currentColor" />
  </svg>
);

export const IconWarn: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)}>
    <path d="M8 2.5L14 13H2L8 2.5z" />
    <line x1="8" y1="6.5" x2="8" y2="9.5" />
    <circle cx="8" cy="11.5" r="0.5" fill="currentColor" />
  </svg>
);

export const IconCheck: React.FC<IconProps> = ({ size = 12, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.8}>
    <polyline points="3.5 8.5 6.5 11.5 12.5 4.5" />
  </svg>
);

export const IconClose: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.6}>
    <line x1="4" y1="4" x2="12" y2="12" />
    <line x1="12" y1="4" x2="4" y2="12" />
  </svg>
);

export const IconShield: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)}>
    <path d="M8 2l5 2v4c0 3.2-2.2 5.2-5 6-2.8-.8-5-2.8-5-6V4l5-2z" />
  </svg>
);

export const IconChevRight: React.FC<IconProps> = ({ size = 12, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.6}>
    <polyline points="6 4 10 8 6 12" />
  </svg>
);

export const IconTrash: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)}>
    <polyline points="3 4.5 13 4.5" />
    <path d="M5 4.5V3h6v1.5M4.5 4.5l.6 8.5h5.8l.6-8.5" />
  </svg>
);

export const IconRefresh: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg {...baseProps(size, className)}>
    <path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9" />
    <polyline points="13.5 2.5 13.5 5.5 10.5 5.5" />
  </svg>
);

export const IconTerminal: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg {...baseProps(size, className)}>
    <polyline points="3 5 6 8 3 11" />
    <line x1="8" y1="11" x2="13" y2="11" />
  </svg>
);

export const IconFolder: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)}>
    <path d="M2 4a1 1 0 0 1 1-1h3.2L8 4.8H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V4z" />
  </svg>
);

export const IconPlus: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg {...baseProps(size, className)} strokeWidth={1.6}>
    <line x1="8" y1="3" x2="8" y2="13" />
    <line x1="3" y1="8" x2="13" y2="8" />
  </svg>
);

export const IconEmptyBox: React.FC<IconProps> = ({ size = 22, className }) => (
  <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
    <rect x="3" y="5" width="18" height="14" rx="2" />
    <polyline points="3 13 8 13 10 15 14 15 16 13 21 13" />
  </svg>
);
