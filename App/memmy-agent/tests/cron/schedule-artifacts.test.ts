import path from "node:path";
import { describe, expect, it } from "vitest";
import { collectScheduleRunOutput } from "../../src/cron/schedule-artifacts.js";

describe("collectScheduleRunOutput", () => {
  it("merges tool records and delivered media, deduplicates, filters scripts and falls back to delivered content", () => {
    const cwd = path.resolve("/workspace/demo");
    const output = collectScheduleRunOutput({
      cwd,
      messages: [
        {
          role: "assistant",
          tool_calls: [
            { id: "c1", function: { name: "write_file", arguments: JSON.stringify({ path: "reports/weekly.md" }) } },
            { id: "c2", function: { name: "write_file", arguments: JSON.stringify({ path: "scripts/build.py" }) } },
            { id: "c3", function: { name: "edit_file", arguments: JSON.stringify({ path: "notes/summary.txt" }) } },
            { id: "c4", function: { name: "generate_image", arguments: "{}" } },
          ],
        },
        { role: "tool", tool_call_id: "c1", name: "write_file", content: `Successfully wrote ${path.join(cwd, "reports/weekly.md")}` },
        { role: "tool", tool_call_id: "c2", name: "write_file", content: `Successfully wrote ${path.join(cwd, "scripts/build.py")}` },
        { role: "tool", tool_call_id: "c3", name: "edit_file", content: "Successfully edited file" },
        { role: "tool", tool_call_id: "c4", name: "generate_image", content: JSON.stringify({ artifacts: [{ path: "/tmp/shanghai.png" }] }) },
      ],
      deliveredMedia: ["/tmp/shanghai.png", "/tmp/report.pdf", "/tmp/ignore.sh"],
      deliveredContents: ["周报和配图已生成，请查收。"],
      response: null,
    });

    expect(output.summary).toBe("周报和配图已生成，请查收。");
    expect(output.artifacts.map((a) => [a.name, a.kind, a.url])).toEqual([
      ["weekly.md", "file", path.join(cwd, "reports/weekly.md")],
      ["summary.txt", "file", path.join(cwd, "notes/summary.txt")],
      ["shanghai.png", "image", "/tmp/shanghai.png"],
      ["report.pdf", "file", "/tmp/report.pdf"],
    ]);
  });

  it("prefers response.content and ignores failed tools or unresolvable relative paths", () => {
    const output = collectScheduleRunOutput({
      messages: [
        { role: "assistant", tool_calls: [{ id: "e1", function: { name: "write_file", arguments: JSON.stringify({ path: "rel.md" }) } }] },
        { role: "tool", tool_call_id: "e1", name: "write_file", content: "Error writing file: denied" },
      ],
      deliveredContents: ["fallback"],
      response: { content: "final response", media: ["/tmp/direct.pdf"] },
    });

    expect(output.summary).toBe("final response");
    expect(output.artifacts).toEqual([{ id: "/tmp/direct.pdf", name: "direct.pdf", kind: "file", url: "/tmp/direct.pdf" }]);
  });
});
