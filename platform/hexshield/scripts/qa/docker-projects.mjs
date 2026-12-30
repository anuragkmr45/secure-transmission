export function requireHexshieldComposeProject(value, label = "Docker Compose project") {
  const project = String(value ?? "").trim();
  if (!/^hexshield-[a-z0-9][a-z0-9-]*$/.test(project)) {
    throw new Error(`${label} must start with hexshield- and contain only lowercase letters, numbers, and hyphens`);
  }
  return project;
}
