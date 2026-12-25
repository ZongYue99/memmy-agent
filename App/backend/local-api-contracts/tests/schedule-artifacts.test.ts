import { describe, expect, it } from "vitest";
import { deliverableArtifactKind, pathsFromScheduleTool } from "../src/schedules/schedule-artifacts.js";

describe("schedule artifact receipts", () => {
  it("keeps documents and images and drops code, logs and files without an extension", () => {
    expect(deliverableArtifactKind("科学喝水指南.md")).toBe("file");
    expect(deliverableArtifactKind("report.PDF")).toBe("file");
    expect(deliverableArtifactKind("/workspace/photo.PNG")).toBe("image");
    expect(deliverableArtifactKind("build.py")).toBeNull();
    expect(deliverableArtifactKind("engine.log")).toBeNull();
    expect(deliverableArtifactKind("Makefile")).toBeNull();
  });

  it("reads write, edit and image tool receipts", () => {
    expect(pathsFromScheduleTool({ name: "write_file", args: { path: "notes/brief.md" }, ok: true, output: "File written." })).toEqual(["notes/brief.md"]);
    expect(pathsFromScheduleTool({
      name: "write_file", args: { path: "ignored.md" }, ok: true, output: "Successfully wrote /workspace/brief.md\n\nLint results:\n- skipped"
    })).toEqual(["/workspace/brief.md"]);
    expect(pathsFromScheduleTool({ name: "edit_file", args: { path: "reports/weekly.md" }, ok: true, output: "Successfully edited file" })).toEqual(["reports/weekly.md"]);
    expect(pathsFromScheduleTool({
      name: "generate_image", args: {}, ok: true,
      output: JSON.stringify({ artifacts: [{ path: "/workspace/.memmy/media/generated/img.png" }, { path: "" }] })
    })).toEqual(["/workspace/.memmy/media/generated/img.png"]);
    expect(pathsFromScheduleTool({ name: "read_file", args: { path: "brief.md" }, ok: true, output: "Successfully wrote /workspace/brief.md" })).toEqual([]);
    expect(pathsFromScheduleTool({ name: "write_file", args: { path: "brief.md" }, ok: false, output: "File written." })).toEqual([]);
    expect(pathsFromScheduleTool({ name: "generate_image", args: {}, ok: true, output: "not json" })).toEqual([]);
  });

  it("uses the requested path for successful resource artifact receipts", () => {
    const write = { name: "memmate-execution__write_file", args: { path: "reports/项目简报.docx" }, ok: true,
      output: JSON.stringify({ artifact: { artifactId: "resource-artifact:verified" } }) };
    expect(pathsFromScheduleTool(write)).toEqual(["reports/项目简报.docx"]);
    for (const change of [
      { name: "read_file" }, { ok: false }, { args: {} },
      { output: JSON.stringify({ artifact: { artifactId: "" } }) },
      { output: JSON.stringify({ artifact: { artifactId: "resource-artifact:verified" }, isError: true }) },
      { output: JSON.stringify({ artifact: { artifactId: "resource-artifact:verified" }, error: "write failed" }) }
    ]) expect(pathsFromScheduleTool({ ...write, ...change })).toEqual([]);
  });
});
