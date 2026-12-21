import { RunDetailPage } from '../../../components/run-detail.tsx';
export default async function Page({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <RunDetailPage id={id} />;
}
