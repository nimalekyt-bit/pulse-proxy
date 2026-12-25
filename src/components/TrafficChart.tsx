import React, { useMemo, useState } from 'react';

interface TrafficChartProps {
  rxSeries: number[];
  txSeries: number[];
  formatRate: (bps: number) => string;
}

export const TrafficChart: React.FC<TrafficChartProps> = ({ rxSeries, txSeries, formatRate }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const width = 800;
  const height = 110;
  const padTop = 8;
  const padBottom = 6;
  const innerH = height - padTop - padBottom;

  const { rxPath, rxArea, txPath, txArea, maxVal } = useMemo(() => {
    const n = Math.max(2, rxSeries.length, txSeries.length);
    const maxV = Math.max(1024 * 32, ...rxSeries, ...txSeries);
    const stepX = width / (n - 1);

    const build = (arr: number[]) => {
      const pts = arr.map((v, i) => {
        const x = i * stepX;
        const y = padTop + innerH - Math.min(1, v / maxV) * innerH;
        return [x, y] as const;
      });
      if (pts.length === 0) return { line: '', area: '' };
      let line = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
      for (let i = 1; i < pts.length; i++) {
        const [x0, y0] = pts[i - 1];
        const [x1, y1] = pts[i];
        const mx = (x0 + x1) / 2;
        line += ` C ${mx.toFixed(1)} ${y0.toFixed(1)}, ${mx.toFixed(1)} ${y1.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`;
      }
      const area = `${line} L ${pts[pts.length - 1][0].toFixed(1)} ${height - padBottom} L ${pts[0][0].toFixed(1)} ${height - padBottom} Z`;
      return { line, area };
    };

    const rx = build(rxSeries);
    const tx = build(txSeries);
    return { rxPath: rx.line, rxArea: rx.area, txPath: tx.line, txArea: tx.area, maxVal: maxV };
  }, [rxSeries, txSeries]);

  const handleMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const frac = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const idx = Math.round(frac * (rxSeries.length - 1));
    setHoverIdx(idx);
  };

  return (
    <div className="relative flex-1 min-h-[90px] w-full">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        preserveAspectRatio="none"
        className="w-full h-full cursor-crosshair"
        onMouseMove={handleMove}
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22c55e" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#22c55e" stopOpacity="0.02" />
          </linearGradient>
          <linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.32" />
            <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {[0.25, 0.5, 0.75].map((f) => (
          <line
            key={f}
            x1="0"
            x2={width}
            y1={padTop + innerH * f}
            y2={padTop + innerH * f}
            stroke="#1e2430"
            strokeDasharray="4 4"
            strokeWidth="1"
          />
        ))}

        {rxArea && <path d={rxArea} fill="url(#rxGrad)" />}
        {rxPath && <path d={rxPath} fill="none" stroke="#4ade80" strokeWidth="1.8" />}
        {txArea && <path d={txArea} fill="url(#txGrad)" />}
        {txPath && <path d={txPath} fill="none" stroke="#38bdf8" strokeWidth="1.6" />}

        {hoverIdx !== null && (
          <line
            x1={(hoverIdx / Math.max(1, rxSeries.length - 1)) * width}
            x2={(hoverIdx / Math.max(1, rxSeries.length - 1)) * width}
            y1={padTop}
            y2={height - padBottom}
            stroke="#475569"
            strokeWidth="1"
          />
        )}
      </svg>

      <div className="pointer-events-none absolute top-1 left-2 text-[9px] font-mono text-[#64748b]">
        peak {formatRate(maxVal)}
      </div>

      {hoverIdx !== null && (
        <div className="pointer-events-none absolute top-1 right-2 px-2 py-0.5 rounded bg-[#0f131a]/95 border border-[#2a3140] font-mono text-[10px] flex items-center gap-2 shadow-lg">
          <span className="text-emerald-400">↓ {formatRate(rxSeries[hoverIdx] ?? 0)}</span>
          <span className="text-[#38bdf8]">↑ {formatRate(txSeries[hoverIdx] ?? 0)}</span>
        </div>
      )}
    </div>
  );
};
