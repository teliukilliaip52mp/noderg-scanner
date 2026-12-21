import { VerifyPage } from '../../components/auth-forms.tsx';
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ token?: string; lang?: string }>;
}) {
  const { token, lang } = await searchParams;
  return <VerifyPage token={token || ''} language={lang} />;
}
