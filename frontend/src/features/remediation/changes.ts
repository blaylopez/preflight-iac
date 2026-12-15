import { diffLines } from "diff";
export function compare(original: string, proposed: string) {
  const before = original.replaceAll("\r\n", "\n");
  const after = proposed.replaceAll("\r\n", "\n");
  if (
    before.length > 50000 ||
    after.length > 50000 ||
    before.split("\n").length + after.split("\n").length > 4000
  )
    return null;
  const parts = diffLines(before, after, { maxEditLength: 1200, timeout: 150 });
  if (!parts) return null;
  let oldLine = 0,
    newLine = 0,
    added = 0,
    removed = 0;
  const rows = parts.flatMap((part) => {
    const lines = part.value.split("\n");
    if (lines.at(-1) === "") lines.pop();
    if (part.added) added += lines.length;
    if (part.removed) removed += lines.length;
    return lines.map((text, index) => ({
      old: part.added ? null : ++oldLine,
      next: part.removed ? null : ++newLine,
      mark: part.added ? "+" : part.removed ? "−" : " ",
      text,
      noNewline: index === lines.length - 1 && !part.value.endsWith("\n"),
    }));
  });
  return { added, removed, rows };
}
