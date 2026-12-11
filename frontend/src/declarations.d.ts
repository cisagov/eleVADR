declare module "*.css";

declare module "*.svg" {
  const url: string;
  export default url;
}

declare namespace React {
  interface InputHTMLAttributes<T> {
    webkitdirectory?: string;
    directory?: string;
  }
}

interface ImportMetaEnv {
  readonly VITE_DETECTION_ANALYSIS_URL?: string;
  readonly VITE_DRILLDOWN_BASE_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
  glob(
    pattern: string | string[],
    options: { query: string; import: string; eager: true },
  ): Record<string, string>;
}
