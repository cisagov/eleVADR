import React from "react";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import "@testing-library/jest-dom";
import DetectionConfiguration from "../app/components/DetectionConfiguration/DetectionConfiguration";
import {
  createEmptyProfile,
  saveProfile,
} from "../app/components/DetectionConfiguration/profile";

function seed(ports: Array<number | undefined>) {
  localStorage.clear();
  const profile = createEmptyProfile();
  profile.name = "Port editing";
  profile.communicationPairs = ports.map((port, i) => ({
    id: `p${i}`,
    sourceIp: `10.0.0.${i + 1}`,
    destinationIp: "10.0.1.1",
    protocol: "tcp",
    service: "",
    destinationPort: port,
    source: "zeek",
    confidence: "low",
    reason: "",
    observedCount: 1,
  })) as never;
  saveProfile(profile);
}

function openCommunicationsFiltered(filter: string) {
  render(<DetectionConfiguration open onClose={() => undefined} />);
  fireEvent.click(
    screen.getByRole("button", { name: /Observed Communications/ }),
  );
  fireEvent.change(screen.getByLabelText("Show communications"), {
    target: { value: filter },
  });
}
const portBoxes = () => screen.getAllByRole("spinbutton") as HTMLInputElement[];

describe("editing a communication's port while an invalid-port filter is on", () => {
  beforeEach(() => seed([0, 502, 0]));

  it("lists only the invalid-port rows", () => {
    openCommunicationsFiltered("bad-port");
    expect(portBoxes().map((box) => box.value)).toEqual(["0", "0"]);
  });

  it("keeps the row on screen when the field is cleared and a new valid port is typed", () => {
    openCommunicationsFiltered("bad-port");
    fireEvent.change(portBoxes()[0], { target: { value: "" } });
    expect(portBoxes()).toHaveLength(2); // clearing used to make the row vanish
    fireEvent.change(portBoxes()[0], { target: { value: "443" } });
    expect(portBoxes().map((box) => box.value)).toEqual(["443", "0"]); // fixed row still listed
  });

  it("does not let the spinner go below 1", () => {
    openCommunicationsFiltered("bad-port");
    const box = portBoxes()[0];
    expect(box).toHaveAttribute("min", "1");
    expect(box).toHaveAttribute("max", "65535");
  });

  it("Refresh list drops the rows that are now fixed", () => {
    openCommunicationsFiltered("bad-port");
    fireEvent.change(portBoxes()[0], { target: { value: "443" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh list" }));
    expect(portBoxes().map((box) => box.value)).toEqual(["0"]);
  });

  it("Show all returns every row", () => {
    openCommunicationsFiltered("bad-port");
    fireEvent.click(screen.getByRole("button", { name: "Show all" }));
    expect(portBoxes()).toHaveLength(3);
  });

  it("the Show menu counts update live as ports are fixed", () => {
    openCommunicationsFiltered("bad-port");
    expect(
      within(screen.getByLabelText("Show communications")).getByText(
        /invalid port.*\(2\)/,
      ),
    ).toBeInTheDocument();
    fireEvent.change(portBoxes()[0], { target: { value: "443" } });
    expect(
      within(screen.getByLabelText("Show communications")).getByText(
        /invalid port.*\(1\)/,
      ),
    ).toBeInTheDocument();
  });
});

describe("Go to from a validation error applies the matching filter", () => {
  beforeEach(() => seed([0, 502, 0, 443, 0]));

  it("opens Observed Communications showing only the entries with the invalid port", () => {
    render(<DetectionConfiguration open onClose={() => undefined} />);
    fireEvent.click(screen.getByRole("button", { name: /Complete Context/ }));
    expect(
      screen.getByText(/Fix these first: 3 entries have an invalid value/),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: /Go to Observed Communications/ }),
    );
    expect(
      (screen.getByLabelText("Show communications") as HTMLSelectElement).value,
    ).toBe("bad-port");
    expect(portBoxes().map((box) => box.value)).toEqual(["0", "0", "0"]);
    expect(
      screen.getByText(/Showing 3 of 5 communications/),
    ).toBeInTheDocument();
  });

  it("a duplicate problem opens the duplicates view", () => {
    localStorage.clear();
    const profile = createEmptyProfile();
    profile.name = "Duplicates";
    profile.communicationPairs = ["a", "b"].map((id) => ({
      id,
      sourceIp: "10.0.0.1",
      destinationIp: "10.0.1.1",
      protocol: "tcp",
      service: "",
      destinationPort: 502,
      source: "zeek",
      confidence: "low",
      reason: "",
      observedCount: 1,
    })) as never;
    saveProfile(profile);
    render(<DetectionConfiguration open onClose={() => undefined} />);
    fireEvent.click(screen.getByRole("button", { name: /Complete Context/ }));
    fireEvent.click(
      screen.getByRole("button", {
        name: /Go to Observed Communications \(filtered/,
      }),
    );
    expect(
      (screen.getByLabelText("Show communications") as HTMLSelectElement).value,
    ).toBe("duplicate");
  });
});
