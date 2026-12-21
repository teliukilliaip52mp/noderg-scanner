import { readFile, writeFile } from 'node:fs/promises';
import { createReportPdf } from '../apps/web/lib/pdf-report.ts';
for (const language of ['uk', 'en', 'de']) {
  const stem='reports/predefense/demo-ai-'+language;
  const report=JSON.parse(await readFile(stem+'.json','utf8'));
  if(report.ai?.summary?.status!=='completed')throw Error('No completed saved summary');
  const blob=await createReportPdf({report,locale:language,ai:{status:'not-requested',explanations:[],...report.ai}});
  await writeFile(stem+'.pdf',new Uint8Array(await blob.arrayBuffer()));
  console.log(language+': saved PDF from existing summary, without generation');
}
