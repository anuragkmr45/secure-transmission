// Centralized chart palette — "Obsidian Sand / Copper Glass".
// Hex values keep recharts SVG attribute parsing reliable across browsers.
export const chartTheme = {
  navy: "#622B14", // espresso (deep brand anchor)
  indigo: "#995F2F", // copper (primary series)
  steel: "#978F66", // olive (secondary calm series)
  sand: "#E4D6A9", // parchment (tertiary / fill)
  grid: "#D8CCAA", // ink-line dashed grid
  axis: "#7E764F", // olive-600 axis labels
  border: "#B9AC85", // ink-line-strong card border
  success: "#4F7A4A", // muted forest
  warning: "#C8861F", // amber-copper
  danger: "#B23A2E", // oxide red
} as const;

export const tooltipStyle = {
  borderRadius: 10,
  border: `1px solid ${chartTheme.border}`,
  background: "#FBF8F1",
  color: "#241008",
  fontSize: 12,
  boxShadow: "0 10px 30px -16px rgba(36, 16, 8, 0.28)",
  padding: "8px 10px",
};

export const axisTick = { fontSize: 11, fill: chartTheme.axis };
