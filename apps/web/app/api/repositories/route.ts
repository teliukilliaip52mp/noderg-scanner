import { requireUser } from '../../../lib/auth.ts';
import {
  githubJson,
  githubToken,
  listRepositories,
  parseRepository,
  parseGithubProfile,
  analyzableRepositories,
} from '../../../lib/github.ts';
import { AppError, errorResponse } from '../../../lib/http.ts';
export const runtime = 'nodejs';
export async function GET(request: Request) {
  try {
    const user = await requireUser(request),
      url = new URL(request.url);
    const page = Number(url.searchParams.get('page') || 1);
    if (!Number.isInteger(page) || page < 1 || page > 100)
      throw new AppError('INVALID_INPUT');
    const repository = url.searchParams.get('repository');
    if (!repository) {
      const input = url.searchParams.get('profile');
      const profile = input === null ? undefined : parseGithubProfile(input);
      const candidates = await listRepositories(user.id, page, profile);
      const repositories = await analyzableRepositories(
        candidates,
        await githubToken(user.id),
      );
      return Response.json(
        {
          repositories,
          hasMore: candidates.length === 50 && page < 100,
          filteredOut: candidates.length - repositories.length,
          profile,
        },
        { headers: { 'cache-control': 'no-store' } },
      );
    }
    const name = parseRepository(repository),
      token = await githubToken(user.id);
    const metadata = await githubJson<{
      full_name: string;
      default_branch: string;
      private: boolean;
    }>('/repos/' + name, token);
    const branches = await githubJson<Array<{ name: string }>>(
      '/repos/' + name + '/branches?per_page=100&page=' + page,
      token,
    );
    return Response.json(
      {
        repository: metadata.full_name,
        private: metadata.private,
        defaultBranch: metadata.default_branch,
        branches: branches.map((item) => item.name),
        hasMore: branches.length === 100,
      },
      { headers: { 'cache-control': 'no-store' } },
    );
  } catch (error) {
    return errorResponse(error);
  }
}
