import {readFile,writeFile,mkdir} from 'node:fs/promises';
const m=JSON.parse(await readFile('reports/code-comparison-expanded/metrics.json','utf8'));
const labels=JSON.parse(await readFile('benchmarks/secbench-expanded/labels.json','utf8'));
const sca=JSON.parse(await readFile('reports/sca-comparison-expanded/metrics.json','utf8'));
const out='reports/code-comparison-expanded';
const names=Object.keys(m.metrics),quote=s=>'"'+String(s??'').replaceAll('"','""')+'"';
const csv=(file,rows)=>writeFile(out+'/'+file,'\uFEFF'+rows.map(r=>r.map(quote).join(',')).join('\r\n')+'\r\n');
await csv('all-200-decisions.csv',[['case','package','advisory','variant','expected',...names],...m.rows.map(r=>[r.caseKey,r.package,r.canonicalId,r.variant,Number(r.expected),...names.map(n=>Number(r.predictions[n]))])]);
await csv('corpus-100.csv',[['case','package','CVE_or_GHSA','canonical_GHSA','vulnerable','fixed','family','file','vulnerable_region','fixed_region'],...labels.targets.map(t=>[t.caseKey,t.package,t.aliases.find(a=>a.startsWith('CVE-'))??t.canonicalId,t.canonicalId,t.vulnerableVersion,t.fixedVersion,t.family,t.file,JSON.stringify(t.matchRegions.vulnerable),JSON.stringify(t.matchRegions.fixed)])]);
await csv('metrics.csv',[['configuration','N','TP','FP','FN','TN','P','R','F1','macro_F1','negative_abstentions'],...names.map(n=>{const v=m.metrics[n];return[n,v.observations,v.TP,v.FP,v.FN,v.TN,v.precision,v.recall,v.f1,m.macroF1[n],v.negativeAbstentions];})]);
const f=m.metrics['NodeRG integrated'],b=m.metrics['External union'];
const diff=m.comparison.differencePercentagePoints.toFixed(2),ci=m.comparison.pairedClusterBootstrap.percentile95.map(x=>x.toFixed(2));
const text=`NodeRG: розширена перевірка 02.12.2026

100 різних канонічних advisory у 100 різних npm-пакетах (94 з CVE, 6 лише GHSA).
Для кожного: точний уразливий і виправлений релізи. Разом 200 цільових спостережень, 13 251 JS/TS-файл.
Попередні 9 advisory пілоту виключено. Немає штучного тиражування одного дефекту.
Класи: ${JSON.stringify(m.counts.families)}.

SAST, повний NodeRG: TP=${f.TP}, FP=${f.FP}, FN=${f.FN}, TN=${f.TN}; P=${f.precision}, R=${f.recall}, F1=${f.f1}.
Зовнішній OR (Semgrep CE community + CodeQL + Snyk): TP=${b.TP}, FP=${b.FP}, FN=${b.FN}; F1=${b.f1}.
Різниця F1: ${diff} відсоткового пункта; 95% парний кластерний bootstrap [${ci.join('; ')}], 20 000 повторів, seed 20261202.
Розмітка цільова: відповідне сімейство CWE та перетин функції/зв’язаного regex за рядком і колонкою. Це не точність усіх ${f.totalAlerts} повідомлень.
Виходи інших ділянок не названо ані TP, ані FP. Виправлена версія є негативним контролем лише щодо визначеного advisory.

SCA на тих самих 100 advisory / 200 версіях: ${JSON.stringify(sca.metrics)}.
Два штучно складені інвентарі package-lock v3 містять по 100 прямих точних пакетів, без транзитивного графа.
OSV задає еталон стану релізів; його не оцінюємо як незалежний детектор. NodeRG та npm audit мають спільне npm-джерело advisory.

Першоджерело: SecBench.js, commit 5d362353550a8baa42bba34edd26e5fb86d41b60.
https://github.com/cristianstaicu/SecBench.js/tree/5d362353550a8baa42bba34edd26e5fb86d41b60
Версії: OSV API https://api.osv.dev/v1/query та офіційні архіви registry.npmjs.org.
Повні URL, архівні SHA-256 та хеші файлів у manifest.json; координати та advisory у labels.json.

Обмеження: історичний нерандомний корпус; нерівні класи; один перегляд джерел без другого незалежного експерта; експлойти не виконувалися; усі повідомлення не розмічені.
Snyk SARIF повідомляє 8 невдалих розборів файлів сукупно без назв; належність до цільових файлів не встановлена. Відсутні позитивні повідомлення залишаються FN.
Перший Semgrep-запуск пропустив dist/build через типові .semgrepignore-фільтри. Обидва набори повторно запущено з --x-ignore-semgrepignore-files та лімітом 2 MiB, відповідним маніфесту. Вибірка й правила детекторів не змінювалися; початкові виходи збережено в attempt-default-semgrep.
CodeQL перепущено з 10 GiB пам’яті та 4 потоками через надмірне скидання проміжних даних на диск; база й набір запитів ті самі. Збережено квитанції обох спроб.

Відтворення з кореня вихідного проєкту (потребує встановлених CLI та Snyk-авторизації):
npm.cmd run build
node scripts/prepare-expanded-benchmark.mjs
node scripts/prepare-expanded-pairs.mjs
node scripts/freeze-expanded-benchmark.mjs
node scripts/benchmark-code-comparison.mjs --root=benchmarks/secbench-expanded --output=reports/code-comparison-expanded --only=noderg,eslint,semgrep-community,semgrep-noderg,codeql,snyk --all-manifest-files --semgrep-jobs=4 --codeql-ram=10240 --codeql-threads=4 --tool-timeout-ms=1800000
node --experimental-strip-types scripts/materialize-code-report.mjs --root=benchmarks/secbench-expanded --output=reports/code-comparison-expanded
node scripts/score-expanded-benchmark.mjs
node scripts/benchmark-expanded-sca.mjs
node scripts/summarize-expanded-benchmark.mjs
node --test scripts/expanded-evaluation.test.mjs

Пакети не встановлюються й не виконуються. Snyk отримує лише публічний контрольний корпус; код NodeRG туди не передавався.
Офіційний відсоток текстових збігів визначає лише кафедральна перевірка. Ці матеріали його не замінюють.
`;
await writeFile(out+'/Відтворення_100.txt',text);
await writeFile(out+'/coverage-correction.json',JSON.stringify({reason:'Default Semgrep ignore rules skipped 22 target observations in dist/build. Corrected to honor the frozen manifest, without changing targets, labels or detector rules.',previous:'attempt-default-semgrep',flags:['--x-ignore-semgrepignore-files','--max-target-bytes=2097152'],finalTargetUnavailable:{community:m.metrics['Semgrep CE community'].unavailable,custom:m.metrics['NodeRG Semgrep rules'].unavailable}},null,2));
console.log(JSON.stringify({corpusCSV:100,decisionCSV:200,metrics:names.length}));
