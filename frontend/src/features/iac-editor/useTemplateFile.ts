import { useEffect, useEffectEvent, useRef, useState } from "react";
import { readTemplate } from "../../services/templateFile";
import { languages, type AuditRequest } from "../../types/audit";

export function useTemplateFile(
  busy: boolean,
  load: (doc: AuditRequest) => void,
) {
  const source = useRef<HTMLElement>(null);
  const revision = useRef(0);
  const [dragging, drag] = useState(false);
  const [notice, notify] = useState({
    message: "",
    error: false,
    pending: false,
  });

  // Una edición o una segunda carga invalida las lecturas anteriores.
  function cancel() {
    revision.current++;
    if (notice.message) notify({ message: "", error: false, pending: false });
  }
  useEffect(
    () => () => {
      revision.current++;
    },
    [],
  );

  async function open(files: ArrayLike<File>) {
    if (busy) return;
    const ticket = ++revision.current;
    notify({ message: "Leyendo archivo…", error: false, pending: true });
    const result = await readTemplate(files);
    if (ticket !== revision.current) return;
    if (typeof result === "string") {
      notify({ message: result, error: true, pending: false });
      return;
    }
    load(result);
    notify({
      message: "Archivo cargado · " + languages[result.iac_type],
      error: false,
      pending: false,
    });
  }

  // Capturar antes que CodeMirror para impedir que inserte archivos sin validación.
  const handle = useEffectEvent((event: DragEvent) => {
    const data = event.dataTransfer;
    if (!data || (!data.types.includes("Files") && !data.files.length)) return;
    event.preventDefault();
    event.stopPropagation();
    const inside = (target: EventTarget | null) =>
      target instanceof Node && source.current?.contains(target);
    if (event.type === "dragleave") {
      if (!inside(event.relatedTarget)) drag(false);
      return;
    }
    const allowed =
      !busy && inside(event.target) && !document.querySelector("dialog[open]");
    if (event.type === "drop") {
      drag(false);
      if (allowed) void open(data.files);
    } else {
      data.dropEffect = allowed ? "copy" : "none";
      drag(!!allowed);
    }
  });
  useEffect(() => {
    const events = ["dragenter", "dragover", "dragleave", "drop"] as const;
    for (const event of events) window.addEventListener(event, handle, true);
    return () => {
      for (const event of events)
        window.removeEventListener(event, handle, true);
    };
  }, []);
  return { source, dragging, notice, open, cancel };
}
