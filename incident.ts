export interface Incident {
  ownerId: string;
  summary: string;
}

// Control for the authorization review: scope a summary to its owner.
export function visibleSummary(incident: Incident, viewerId: string): string | null {
  return incident.ownerId === viewerId ? incident.summary : null;
}
