/** Pure input normalization, shared by the picker and server validation. */
function githubPath(value: unknown, profile = false): string | null {
  if (typeof value !== 'string' || value.length > 300) return null;
  let name = value.trim();
  if (profile) name = name.replace(/^@/, '');
  if (name.startsWith('https://')) {
    let url: URL;
    try {
      url = new URL(name);
    } catch {
      return null;
    }
    if (
      !['github.com', 'www.github.com'].includes(url.hostname) ||
      url.port ||
      url.username ||
      url.password ||
      (!profile && (url.search || url.hash))
    )
      return null;
    name = url.pathname.replace(/^\//, '').replace(/\/$/, '');
  }
  return name;
}
export function repositoryInput(value: unknown): string | null {
  const name = githubPath(value)?.replace(/\.git$/, '');
  return name &&
    /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/.test(name) &&
    !['.', '..'].includes(name.split('/')[1]!)
    ? name
    : null;
}
export function profileInput(value: unknown): string | null {
  const name = githubPath(value, true);
  return name &&
    /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(name) &&
    !name.endsWith('-')
    ? name
    : null;
}
export function githubInput(
  value: unknown,
): { kind: 'repository' | 'profile'; value: string } | null {
  const repository = repositoryInput(value);
  if (repository) return { kind: 'repository', value: repository };
  const profile = profileInput(value);
  return profile ? { kind: 'profile', value: profile } : null;
}
