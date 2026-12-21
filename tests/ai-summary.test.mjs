import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanSources } from '../dist/index.js';
import { summarizeReport, usableReportSummary } from '../dist/ai.js';

const reply = {
  overview:
    'The report flags dynamic code execution and requires context review.',
  priorities: [
    {
      findingIndex: 0,
      reason: 'Review who controls the value passed to the execution API.',
    },
  ],
  actionPlan: ['Replace dynamic execution with explicit supported operations.'],
  limitations:
    'The snippet does not establish route reachability or upstream validation.',
};
const report = await scanSources([{ file: 'app.js', source: 'eval(input)' }], {
  dependencies: false,
});
test('report summary uses the saved findings and selected language without modifying the report', async () => {
  const before = JSON.stringify(report);
  for (const language of ['uk', 'en', 'de']) {
    let payload;
    const result = await summarizeReport(report, {
      model: 'fixture',
      language,
      fetch: async (_, init) => {
        payload = JSON.parse(init.body);
        return Response.json({
          message: {
            content: JSON.stringify(
              language === 'uk'
                ? {
                    ...reply,
                    overview:
                      'Звіт містить небезпечний виклик виконання коду з невідомим джерелом аргументу.',
                    limitations:
                      'Досяжність коду та перевірки даних не встановлено; потрібна перевірка розробником.',
                    actionPlan: [
                      'Перевірити джерело аргументу та замінити виконання явними операціями.',
                    ],
                    priorities: [
                      {
                        findingIndex: 0,
                        reason: 'Перевірити джерело даних для виконання коду.',
                      },
                    ],
                  }
                : language === 'de'
                  ? {
                      ...reply,
                      overview:
                        'Der Bericht zeigt eine dynamische Codeausführung und erfordert eine Prüfung.',
                      limitations:
                        'Die Erreichbarkeit und die Validierung sind nicht nachgewiesen.',
                    }
                  : reply,
            ),
          },
          done: true,
        });
      },
    });
    assert.equal(result.status, 'completed');
    assert.equal(result.language, language);
    assert.equal(result.reportHash.length, 64);
    assert.equal(
      JSON.parse(payload.messages[1].content).totals.total,
      report.summary.total,
    );
    assert.match(payload.messages[0].content, /untrusted DATA/);
    assert.equal(JSON.stringify(report), before);
  }
});
test('unrelated or duplicated finding references, truncation and malformed output are rejected', async () => {
  for (const body of [
    {
      ...reply,
      priorities: [{ findingIndex: 999, reason: reply.priorities[0].reason }],
    },
    { ...reply, priorities: [reply.priorities[0], reply.priorities[0]] },
    { ...reply, actionPlan: [] },
    { ...reply, priorities: {} },
    { ...reply, actionPlan: {} },
    { ...reply, status: 'completed' },
  ]) {
    const result = await summarizeReport(report, {
      model: 'fixture',
      fetch: async () =>
        Response.json({ message: { content: JSON.stringify(body) } }),
    });
    assert.equal(result.status, 'failed');
    assert.equal(usableReportSummary(result, report.findings.length), false);
  }
  const truncated = await summarizeReport(report, {
    model: 'fixture',
    fetch: async () =>
      Response.json({
        message: { content: JSON.stringify(reply) },
        done_reason: 'length',
      }),
  });
  assert.equal(truncated.status, 'failed');
});
test('zero findings can produce a limitations summary and network errors preserve the base report', async () => {
  const empty = await scanSources(
    [{ file: 'app.js', source: 'const n = 1;' }],
    { dependencies: false },
  );
  const result = await summarizeReport(empty, {
    model: 'fixture',
    fetch: async () =>
      Response.json({
        message: { content: JSON.stringify({ ...reply, priorities: [] }) },
      }),
  });
  assert.ok(usableReportSummary(result, 0));
  const failed = await summarizeReport(report, {
    model: 'fixture',
    fetch: async () => {
      throw Error('offline');
    },
  });
  assert.equal(failed.status, 'failed');
  await assert.rejects(
    summarizeReport(report, {
      model: 'fixture',
      baseUrl: 'https://example.com',
    }),
    /local HTTP/,
  );
  await assert.rejects(
    summarizeReport(report, {
      model: 'fixture',
      signal: AbortSignal.abort(),
      fetch: async () => {
        throw Error('unexpected request');
      },
    }),
    /abort/i,
  );
});
