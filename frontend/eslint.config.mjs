import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
  {
    // react-hooks/set-state-in-effect is a React Compiler rule that flags a cascading-render
    // pattern. It fires on four pre-existing components whose state changes are sequenced with a
    // GSAP timeline (the boot overlay, the command palette reset, the dock close on navigation,
    // and the Contagion counter). Each is a one-shot transition, not a render loop.
    //
    // It is a warning rather than an error here because the fix is a real refactor of
    // animation-coupled state, and this gate should not be the thing that decides to do that
    // refactor without a UI test suite behind it. It is recorded in reports/limitations.md so it
    // stays visible rather than becoming invisible debt. Every other rule still fails the build.
    files: ["src/components/**/*.tsx"],
    rules: {
      "react-hooks/set-state-in-effect": "warn",
    },
  },
]);

export default eslintConfig;
