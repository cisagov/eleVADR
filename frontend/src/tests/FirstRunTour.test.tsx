import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { describe, expect, it, vi } from "vitest";
import FirstRunTour from "../app/components/FirstRunTour/FirstRunTour";

describe("first-run walkthrough", () => {
  it("moves to a step's section once, and not again each time the page re-renders", () => {
    const first = vi.fn();
    const { rerender } = render(
      <FirstRunTour isOpen onClose={vi.fn()} onGoTo={first} />,
    );
    expect(first).toHaveBeenCalledTimes(1);
    expect(first).toHaveBeenLastCalledWith("overview");

    // The page re-renders and hands over a new function each time; that must not send the reader back.
    const second = vi.fn();
    rerender(<FirstRunTour isOpen onClose={vi.fn()} onGoTo={second} />);
    rerender(<FirstRunTour isOpen onClose={vi.fn()} onGoTo={vi.fn()} />);
    expect(first).toHaveBeenCalledTimes(1);
    expect(second).not.toHaveBeenCalled();
  });

  it("goes to the next step's section when the reader presses Next, using the latest function", () => {
    const first = vi.fn();
    const latest = vi.fn();
    const { rerender } = render(
      <FirstRunTour isOpen onClose={vi.fn()} onGoTo={first} />,
    );
    rerender(<FirstRunTour isOpen onClose={vi.fn()} onGoTo={latest} />);
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(latest).toHaveBeenCalledTimes(1);
    expect(latest).toHaveBeenLastCalledWith("findings");
    expect(first).toHaveBeenCalledTimes(1);
  });

  it("does nothing while closed", () => {
    const onGoTo = vi.fn();
    render(<FirstRunTour isOpen={false} onClose={vi.fn()} onGoTo={onGoTo} />);
    expect(onGoTo).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
