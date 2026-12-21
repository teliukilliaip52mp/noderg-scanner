// Deliberately risky code for static analysis. This file is never executed.
import { exec as runShell } from 'node:child_process';
import { template } from 'lodash';

export function handleRequest(input) {
  const parsed = eval(input.expression);
  const calculate = new Function('value', input.functionBody);
  runShell('echo ' + input.message);
  return template(input.page)({ result: calculate(parsed) });
}
