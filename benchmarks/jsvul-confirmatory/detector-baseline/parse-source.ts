import { parse, type ParserOptions } from '@babel/parser';
import { extname } from 'node:path';

/** Fixed syntax support; no Babel config, plugins or code from the scanned project is loaded. */
export function parseSource(source: string, file: string) {
  const extension = extname(file).toLowerCase();
  const typescript = ['.ts', '.mts', '.cts', '.tsx'].includes(extension);
  const language: NonNullable<ParserOptions['plugins']> = typescript
    ? ['typescript', ...(extension === '.tsx' ? ['jsx' as const] : [])]
    : ['jsx'];
  const options: ParserOptions = {
    sourceType:
      extension === '.cjs'
        ? 'commonjs'
        : extension === '.mjs'
          ? 'module'
          : 'unambiguous',
    sourceFilename: file,
    createImportExpressions: true,
    errorRecovery: false,
    plugins: [...language, 'decorators', 'decoratorAutoAccessors'],
  };
  try {
    return parse(source, options);
  } catch (error) {
    // TypeScript experimentalDecorators (e.g. NestJS) permits parameter decorators.
    // Retry only this dialect mismatch. Other syntax errors remain diagnostics.
    if (
      !typescript ||
      !(error instanceof SyntaxError) ||
      !('reasonCode' in error) ||
      error.reasonCode !== 'UnsupportedParameterDecorator'
    )
      throw error;
    return parse(source, {
      ...options,
      plugins: [...language, 'decorators-legacy', 'decoratorAutoAccessors'],
    });
  }
}
