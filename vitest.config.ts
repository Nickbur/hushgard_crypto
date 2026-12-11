import { defineConfig } from 'vitest/config';

/** Every module here is cryptographic logic, so the whole of src/ is held at the logic bar. */
const LOGIC = { lines: 90, statements: 90, functions: 90, branches: 90 };

export default defineConfig({
    test: {
        environment: 'node',
        // Build-time scripts keep their tests next to them as `*.test.mjs`.
        include: ['src/**/*.test.ts', 'scripts/**/*.test.mjs'],
        env: { TZ: 'UTC' },
        // Argon2id at its real cost (the backup test vector) takes ~0.5 s a call on a busy machine.
        testTimeout: 20_000,
        coverage: {
            enabled: true,
            provider: 'v8',
            include: ['src/**/*.ts', 'scripts/unslop-check.mjs'],
            // Test code itself (the tests next to the code), as in the apps.
            exclude: ['src/**/*.test.ts'],
            reporter: ['text-summary'],
            // `build` fails below these.
            thresholds: {
                // Each file on its own as well: a new module without tests fails `build` instead of hiding in the total.
                perFile: { lines: 80, statements: 80, functions: 80, branches: 80 },
                ...LOGIC,
                'src/**': LOGIC,
            },
        },
    },
});
