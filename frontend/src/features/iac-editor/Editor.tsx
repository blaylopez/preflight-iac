import { useEffect, useImperativeHandle, useRef, type Ref } from "react";
import type { Finding } from "../../types/audit";
import {
  EditorView,
  lineNumbers,
  Decoration,
  GutterMarker,
  gutterLineClass,
  highlightActiveLine,
  highlightActiveLineGutter,
  drawSelection,
} from "@codemirror/view";
import { Compartment, EditorState, RangeSet } from "@codemirror/state";
import {
  StreamLanguage,
  syntaxHighlighting,
  HighlightStyle,
  bracketMatching,
} from "@codemirror/language";
import { history, historyKeymap, defaultKeymap } from "@codemirror/commands";
import { keymap } from "@codemirror/view";
import { yaml } from "@codemirror/lang-yaml";
import { json } from "@codemirror/lang-json";
import { tags } from "@lezer/highlight";

const terraform = StreamLanguage.define({
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match(/^(#|\/\/).*/)) return "comment";
    if (stream.match(/^"(?:[^"\\]|\\.)*"?/)) return "string";
    if (
      stream.match(
        /^(resource|variable|provider|output|data|module|terraform|locals)\b/,
      )
    )
      return "keyword";
    if (stream.match(/^(true|false|null|[0-9]+)\b/)) return "number";
    if (stream.match(/^[\w-]+(?=\s*=)/)) return "propertyName";
    if (stream.match(/^[\w-]+/)) return "variableName";
    stream.next();
    return null;
  },
});
const highlight = HighlightStyle.define([
  { tag: tags.keyword, color: "#ce9bff" },
  { tag: [tags.propertyName, tags.attributeName], color: "#8cbfff" },
  { tag: [tags.string, tags.literal], color: "#a9dfad" },
  { tag: [tags.number, tags.bool], color: "#ffb879" },
  { tag: tags.variableName, color: "#82d9e5" },
  { tag: tags.comment, color: "#8793aa", fontStyle: "italic" },
]);
export type EditorHandle = {
  focus: () => void;
  focusLine: (line: number) => void;
};
const markers = new Compartment();
class AlertMarker extends GutterMarker {
  elementClass = "audit-alert";
}
const alertMarker = new AlertMarker();
const none: Finding[] = [];

function annotations(cm: EditorView, findings: Finding[]) {
  const locations = new Map<number, Finding[]>();
  for (const finding of findings) {
    const line = finding.line_number;
    if (!line || line > cm.state.doc.lines) continue;
    const pos = cm.state.doc.line(line).from;
    locations.set(pos, [...(locations.get(pos) ?? []), finding]);
  }
  const entries = [...locations].sort(([a], [b]) => a - b);
  const highlights = entries.map(([pos, group]) =>
    Decoration.line({
      class: "audit-line " + group[0].severity,
      attributes: {
        title: group.map((f) => f.rule_id + " · " + f.title).join("\n"),
      },
    }).range(pos),
  );
  return [
    EditorView.decorations.of(Decoration.set(highlights)),
    gutterLineClass.of(
      RangeSet.of(entries.map(([pos]) => alertMarker.range(pos))),
    ),
  ];
}

type Props = {
  ref?: Ref<EditorHandle>;
  findings?: Finding[];
  code: string;
  format: string;
  onChange?: (code: string) => void;
  readOnly?: boolean;
  disabled?: boolean;
};
export function Editor({
  ref,
  findings = none,
  code,
  format,
  onChange,
  readOnly,
  disabled,
}: Props) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const update = useRef(onChange);
  update.current = onChange;
  useImperativeHandle(
    ref,
    () => ({
      focus() {
        if (disabled) return;
        view.current?.focus();
        host.current?.closest(".source")?.scrollIntoView({ block: "nearest" });
      },
      focusLine(line) {
        const cm = view.current;
        if (
          !cm ||
          disabled ||
          !Number.isSafeInteger(line) ||
          line < 1 ||
          line > cm.state.doc.lines
        )
          return;
        const pos = cm.state.doc.line(line).from;
        cm.focus();
        cm.dispatch({
          selection: { anchor: pos },
          effects: EditorView.scrollIntoView(pos, { y: "center", x: "start" }),
        });
        (cm.dom.closest(".source") ?? cm.dom).scrollIntoView({
          block: "nearest",
        });
      },
    }),
    [disabled],
  );
  useEffect(() => {
    const cm = new EditorView({
      parent: host.current!,
      doc: code,
      extensions: [
        lineNumbers(),
        markers.of([]),
        EditorState.transactionExtender.of((tr) =>
          tr.docChanged ? { effects: markers.reconfigure([]) } : null,
        ),
        highlightActiveLine(),
        highlightActiveLineGutter(),
        drawSelection(),
        bracketMatching(),
        history(),
        keymap.of([...defaultKeymap, ...historyKeymap]),
        syntaxHighlighting(highlight),
        format === "terraform"
          ? terraform
          : format === "json"
            ? json()
            : yaml(),
        EditorState.readOnly.of(!!readOnly),
        EditorView.editable.of(!readOnly),
        EditorView.contentAttributes.of({
          "aria-label": readOnly
            ? "Propuesta de código"
            : "Código de infraestructura",
          ...(readOnly
            ? { "aria-readonly": "true", tabindex: "0" }
            : { "aria-describedby": "editor-hint" }),
          spellcheck: "false",
          autocapitalize: "off",
        }),
        EditorView.updateListener.of((e) => {
          if (e.docChanged) update.current?.(e.state.doc.toString());
        }),
      ],
    });
    view.current = cm;
    return () => {
      cm.destroy();
      view.current = null;
    };
  }, [format, readOnly]);
  useEffect(() => {
    const cm = view.current;
    if (cm && cm.state.doc.toString() !== code)
      cm.dispatch({
        changes: { from: 0, to: cm.state.doc.length, insert: code },
      });
  }, [code]);
  useEffect(() => {
    const cm = view.current;
    if (!cm || readOnly) return;
    cm.dispatch({ effects: markers.reconfigure(annotations(cm, findings)) });
  }, [findings, format, readOnly]);
  return <div className="editor" ref={host} inert={disabled || undefined} />;
}
