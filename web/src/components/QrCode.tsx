/** Draws the rows of 0 and 1 from the manager. Always dark on white: phones cannot read it otherwise. */
export function QrCode({ rows, label }: { rows: string[]; label: string }) {
  const border = 4;
  const size = rows.length + 2 * border;
  let path = '';
  rows.forEach((row, y) => {
    for (const run of row.matchAll(/1+/g)) path += `M${run.index + border} ${y + border}h${run[0].length}v1h-${run[0].length}z`;
  });
  return (
    <svg className="qr-code" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}
