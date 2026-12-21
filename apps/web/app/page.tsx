import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { SESSION_COOKIE, userBySession } from '../lib/auth.ts';

export default async function Page() {
  const jar = await cookies();
  const user = await userBySession(jar.get(SESSION_COOKIE)?.value);
  redirect(user ? '/repositories' : '/playground');
}
