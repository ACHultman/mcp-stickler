import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "node_modules", "coverage", "build"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-non-null-assertion": "error",
    },
  },
  {
    files: ["scripts/**", "test/fixtures/**/*.mjs"],
    languageOptions: {
      globals: { process: "readonly", console: "readonly", Response: "readonly", URL: "readonly", setTimeout: "readonly", setInterval: "readonly", fetch: "readonly", AbortSignal: "readonly", Buffer: "readonly", clearTimeout: "readonly", clearInterval: "readonly", setImmediate: "readonly", performance: "readonly" },
    },
  },
);
