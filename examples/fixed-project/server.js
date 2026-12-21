import { execFile } from 'node:child_process';

export function handleRequest(input) {
  const parsed = JSON.parse(input.json);
  const calculate = (value) => Number(value) * 2;
  execFile(process.execPath, ['--version']);
  return { result: calculate(parsed.value) };
}
