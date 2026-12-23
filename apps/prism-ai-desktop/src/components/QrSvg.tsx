import React, { useMemo } from 'react';
import { encode } from 'uqr';

interface QrSvgProps {
  value: string;
  size?: number;
}

export const QrSvg: React.FC<QrSvgProps> = ({ value, size = 160 }) => {
  const matrix = useMemo(() => {
    try {
      return encode(value, { ecc: 'M', border: 1 });
    } catch {
      return null;
    }
  }, [value]);

  if (!matrix) {
    return <span className="hint-muted">无法生成二维码</span>;
  }

  const dim = matrix.size;
  return (
    <svg
      viewBox={`0 0 ${dim} ${dim}`}
      width={size}
      height={size}
      shapeRendering="crispEdges"
      role="img"
      aria-label="配对邀请二维码"
      style={{ display: 'block', background: 'var(--qr-paper)' }}
    >
      <rect width={dim} height={dim} fill="var(--qr-paper)" />
      {matrix.data.map((row, y) =>
        row.map((cell, x) =>
          cell ? <rect key={`${x}-${y}`} x={x} y={y} width={1} height={1} fill="var(--qr-ink)" /> : null,
        ),
      )}
    </svg>
  );
};
