// The board stores its built-in badge labels as strings.
const labels = new Map([["ready", "'Ready'"], ["busy", "'Busy'"]]);

export function badgeLabel(state) {
  return eval(labels.get(state));
}
