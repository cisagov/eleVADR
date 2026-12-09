// Web Worker entry: parses JSON off the main thread. All logic lives in
// jsonChunks.ts so it can be tested without a worker.
import { handleParseRequest, type ParseInput } from "./jsonChunks";

const scope = self as unknown as {
  onmessage: ((event: MessageEvent<{ input: ParseInput }>) => void) | null;
  postMessage(message: unknown): void;
};

scope.onmessage = (event) => {
  void handleParseRequest(event.data.input, (message) =>
    scope.postMessage(message),
  );
};
