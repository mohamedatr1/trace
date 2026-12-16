// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import {
  Chip,
  EmptyState,
  ErrorBanner,
  Field,
  NoWorkspace,
  PageHeader,
  SkeletonRows,
  Spinner,
  StatusDot,
  btnGhost,
  btnPrimary,
  btnSmall,
  inputCls,
  selectCls,
} from "./ui";

afterEach(() => {
  cleanup();
});

describe("Spinner", () => {
  it("renders an accessible status with default label and text", () => {
    render(<Spinner />);
    const status = screen.getByRole("status");
    expect(status.getAttribute("aria-label")).toBe("Loading");
    expect(status.textContent).toContain("Loading…");
  });

  it("uses a custom label for both aria and visible text", () => {
    render(<Spinner label="Fetching graph" />);
    const status = screen.getByRole("status");
    expect(status.getAttribute("aria-label")).toBe("Fetching graph");
    expect(status.textContent).toContain("Fetching graph");
    expect(status.textContent).not.toContain("Loading…");
  });
});

describe("ErrorBanner", () => {
  it("renders nothing when the message is empty", () => {
    const { container } = render(<ErrorBanner message="" />);
    expect(container.firstChild).toBeNull();
  });

  it("renders an alert without a retry button by default", () => {
    render(<ErrorBanner message="Something failed" />);
    expect(screen.getByRole("alert").textContent).toContain("Something failed");
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  it("invokes onRetry when the Retry button is clicked", () => {
    const onRetry = vi.fn();
    render(<ErrorBanner message="Request failed" onRetry={onRetry} />);
    const button = screen.getByRole("button", { name: "Retry" });
    fireEvent.click(button);
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});

describe("EmptyState", () => {
  it("renders title, hint and action", () => {
    const onClick = vi.fn();
    render(
      <EmptyState
        title="No results"
        hint="Try a broader query."
        action={
          <button type="button" onClick={onClick}>
            Clear filters
          </button>
        }
      />
    );
    expect(screen.getByText("No results")).toBeTruthy();
    expect(screen.getByText("Try a broader query.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("omits optional hint and action", () => {
    render(<EmptyState title="Nothing here" />);
    expect(screen.getByText("Nothing here")).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("PageHeader", () => {
  it("renders a heading, optional description and trailing children", () => {
    render(
      <PageHeader title="Overview" description="Workspace summary">
        <button type="button">Refresh</button>
      </PageHeader>
    );
    expect(screen.getByRole("heading", { level: 2, name: "Overview" })).toBeTruthy();
    expect(screen.getByText("Workspace summary")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Refresh" })).toBeTruthy();
  });

  it("renders just the title when optional props are absent", () => {
    render(<PageHeader title="Only title" />);
    expect(screen.getByRole("heading", { level: 2, name: "Only title" })).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("Field", () => {
  it("associates the label with the control and renders the hint", () => {
    const { container } = render(
      <Field label="Target" htmlFor="target" hint="Domain or IP">
        <input id="target" defaultValue="example.test" />
      </Field>
    );
    const label = container.querySelector("label")!;
    expect(label.getAttribute("for")).toBe("target");
    expect(label.textContent).toContain("Target");
    const input = screen.getByLabelText(/Target/) as HTMLInputElement;
    expect(input.id).toBe("target");
    expect(input.value).toBe("example.test");
    expect(screen.getByText("Domain or IP")).toBeTruthy();
  });

  it("omits the hint when not provided", () => {
    const { container } = render(
      <Field label="Name">
        <input aria-label="Name" />
      </Field>
    );
    expect(container.querySelectorAll("label > span")).toHaveLength(1);
  });
});

describe("Chip", () => {
  it("applies the neutral tone by default and exposes a title", () => {
    render(<Chip title="Confidence">high</Chip>);
    const el = screen.getByText("high");
    expect(el.getAttribute("title")).toBe("Confidence");
    expect(el.className).toContain("border-[#2E2E2E]");
    expect(el.className).toContain("text-[#B8B5AC]");
  });

  it("switches styling per tone", () => {
    const tones = [
      ["blue", "text-[#7FC4F5]"],
      ["olive", "text-[#D8C77E]"],
      ["red", "text-[#E5A49D]"],
      ["green", "text-[#96C9AE]"],
    ] as const;
    for (const [tone, expected] of tones) {
      const { unmount } = render(<Chip tone={tone}>{tone}</Chip>);
      expect(screen.getByText(tone).className).toContain(expected);
      unmount();
    }
  });
});

describe("StatusDot", () => {
  it("renders distinct colours for unknown, ok and failing states", () => {
    const cases = [
      { ok: null, cls: "bg-[#55534C]", label: "Unknown" },
      { ok: true, cls: "bg-[#5BAE7A]", label: "Healthy" },
      { ok: false, cls: "bg-[#CD5C5C]", label: "Down" },
    ] as const;
    for (const c of cases) {
      const { unmount } = render(<StatusDot ok={c.ok} label={c.label} />);
      const text = screen.getByText(c.label);
      const dot = text.parentElement!.querySelector("span[aria-hidden]")!;
      expect(dot.className).toContain(c.cls);
      unmount();
    }
  });
});

describe("SkeletonRows", () => {
  it("renders five aria-hidden rows by default with decreasing opacity", () => {
    const { container } = render(<SkeletonRows />);
    const root = container.firstElementChild as HTMLElement;
    expect(root.getAttribute("aria-hidden")).toBe("true");
    expect(root.children).toHaveLength(5);
    expect((root.children[0] as HTMLElement).style.opacity).toBe("1");
    expect((root.children[2] as HTMLElement).style.opacity).toBe("0.76");
  });

  it("honours a custom row count", () => {
    const { container } = render(<SkeletonRows rows={2} />);
    const root = container.firstElementChild as HTMLElement;
    expect(root.children).toHaveLength(2);
  });
});

describe("NoWorkspace", () => {
  it("explains the empty state and routes to overview", () => {
    const onGoOverview = vi.fn();
    render(<NoWorkspace onGoOverview={onGoOverview} />);
    expect(screen.getByText("No workspace selected")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Go to Overview" }));
    expect(onGoOverview).toHaveBeenCalledTimes(1);
  });
});

describe("shared class tokens", () => {
  it("exposes non-empty reusable class names for controls and buttons", () => {
    expect(inputCls).toContain("h-9");
    expect(selectCls).toContain("h-9");
    expect(btnPrimary).toContain("bg-[#1E9BF0]");
    expect(btnGhost).toContain("border-[#2A2A2A]");
    expect(btnSmall).toContain("h-7");
  });
});

