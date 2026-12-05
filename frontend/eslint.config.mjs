import js from "@eslint/js";
import tseslint from "typescript-eslint";
import hooksPlugin from "eslint-plugin-react-hooks";
import globals from "globals";

export default tseslint.config(
  // 1. Ignore build folders and config files
  { ignores: ["dist", "node_modules", "build"] },

  // 2. Base JS and TS configurations
  js.configs.recommended,
  ...tseslint.configs.recommended,

  // 3. React and Hooks Configuration
  {
    files: ["**/*.{ts,tsx,js,jsx,mjs}"],
    plugins: {
      "react-hooks": hooksPlugin,
    },
    languageOptions: {
      globals: {
        ...globals.browser,
        ...globals.node,
      },
      parserOptions: {
        ecmaFeatures: {
          jsx: true,
        },
      },
    },
    rules: {
      // Use the recommended hooks rules
      ...hooksPlugin.configs.recommended.rules,

      // eleVADR intentionally synchronizes local UI state in several effects.
      "react-hooks/set-state-in-effect": "off",

      // Empty catch blocks intentionally allow service fallbacks.
      "no-empty": ["error", { allowEmptyCatch: true }],

      // Example: prevent unused variables (warn instead of error)
      "@typescript-eslint/no-unused-vars": "warn",
    },
  },
);
