import { defineConfig } from 'vitest/config';
import ts from 'typescript';

function o1jsDecoratorMetadataPlugin() {
  return {
    name: 'o1js-emit-decorator-metadata',
    enforce: 'pre' as const,
    transform(code: string, id: string) {
      if (!id.endsWith('.ts') || id.includes('node_modules')) return null;
      if (!code.includes('@method') && !code.includes('@state')) return null;
      const transpiled = ts.transpileModule(code, {
        fileName: id,
        compilerOptions: {
          target: ts.ScriptTarget.ES2022,
          module: ts.ModuleKind.ES2022,
          experimentalDecorators: true,
          emitDecoratorMetadata: true,
          useDefineForClassFields: false,
          sourceMap: true,
        },
      });
      return {
        code: transpiled.outputText,
        map: transpiled.sourceMapText ? JSON.parse(transpiled.sourceMapText) : null,
      };
    },
  };
}

export default defineConfig({
  plugins: [o1jsDecoratorMetadataPlugin()],
  test: {
    environment: 'node',
    pool: 'forks',
    poolOptions: {
      forks: {
        maxForks: 2,
        minForks: 1,
      },
    },
    testTimeout: 180_000,
    hookTimeout: 180_000,
    include: ['tests/**/*.test.ts'],
  },
});
