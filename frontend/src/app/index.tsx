import React from "react";
import ReactDOM from "react-dom/client";
import "./index.css";
import App from "./App";
import ErrorBoundary from "./components/ErrorBoundary/ErrorBoundary";
import { initProfileStorage } from "./components/DetectionConfiguration/profile";

const root = ReactDOM.createRoot(
  document.getElementById("root") as HTMLElement,
);

// Saved Contexts are loaded from browser storage once, before the first render, because the app reads them
// synchronously. If that fails the app starts anyway and uses local storage as it always did.
void initProfileStorage()
  .catch((error) =>
    console.warn(
      "eleVADR: could not load saved Contexts from IndexedDB",
      error,
    ),
  )
  .finally(() => {
    root.render(
      <React.StrictMode>
        <ErrorBoundary>
          <App />
        </ErrorBoundary>
      </React.StrictMode>,
    );
  });
