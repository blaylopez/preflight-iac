// Solo para Vite local. Sin traza, perfil persistente ni acceso a otros orígenes.
import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = "http://127.0.0.1:5173";
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({
    viewport: { width: 1366, height: 800 },
    reducedMotion: "reduce",
    hasTouch: true,
    serviceWorkers: "block",
  });
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.name));
  await page.route("**/*", (route) => {
    if (new URL(route.request().url()).origin === origin)
      return route.continue();
    errors.push("origen ajeno");
    return route.abort();
  });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const key = (value) => page.keyboard.press(value);
  const focused = (selector) => page.locator(selector + ":focus").waitFor();
  const absent = (selector) =>
    page.locator(selector).first().waitFor({ state: "detached" });
  async function audit(count) {
    await key("Control+Enter");
    await focused(".output");
    assert.equal(await page.locator(".findings details").count(), count);
  }
  async function destination(id, line) {
    await focused(".source .cm-content");
    await page
      .locator('.audit-line.cm-activeLine[title*="' + id + '"]')
      .waitFor();
    await page
      .getByRole("status")
      .filter({ hasText: new RegExp(id + ".*línea " + line + "$") })
      .waitFor({ state: "attached" });
    await page.waitForFunction(() => {
      const visible = (selector) => {
        const bounds = document.querySelector(selector).getBoundingClientRect();
        return bounds.top >= 0 && bounds.bottom <= innerHeight + 1;
      };
      return visible(".audit-line.cm-activeLine") && visible(".finding-nav");
    });
    assert.equal(
      await page.locator(".audit-alert.cm-activeLineGutter").textContent(),
      String(line),
    );
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
  }
  await page.goto(origin);
  assert.equal(
    await page.locator(".mode").textContent(),
    "Modo local",
    "Se requiere el analizador local sin stack",
  );
  // La ilustración es decorativa. Cambiar la preferencia de movimiento
  // debe detener su animación sin recargar ni cambiar la plantilla.
  const stack = page.locator(".flight-stack");
  assert.equal(await stack.getAttribute("aria-hidden"), "true");
  await page.emulateMedia({ reducedMotion: "no-preference" });
  assert.notEqual(
    await stack
      .locator(".stack-top")
      .evaluate((node) => getComputedStyle(node).animationName),
    "none",
  );
  await page.emulateMedia({ reducedMotion: "reduce" });
  for (const [width, height] of [
    [900, 700],
    [1280, 720],
    [1366, 800],
    [1920, 1080],
  ]) {
    await page.setViewportSize({ width, height });
    assert.ok(
      await page.locator(".result").evaluate((panel) => {
        const steps = panel.querySelector(".steps").getBoundingClientRect();
        const art = panel.querySelector(".flight-stack");
        const bounds = art.getBoundingClientRect();
        const heading = panel
          .querySelector(".intro h3")
          .getBoundingClientRect();
        return (
          steps.bottom <= panel.getBoundingClientRect().bottom &&
          steps.right <= panel.getBoundingClientRect().right &&
          bounds.height > 0 &&
          bounds.bottom <= heading.top + 1 &&
          heading.bottom <= steps.top + 1 &&
          art.getAnimations({ subtree: true }).length === 0 &&
          document.documentElement.scrollWidth <= innerWidth
        );
      }),
      "Panel inicial a " + width,
    );
  }
  const guide = page.getByRole("dialog", { name: "Guía rápida" });
  for (const [width, height] of [
    [320, 688],
    [1280, 720],
  ]) {
    await page.setViewportSize({ width, height });
    await button("Guía rápida").click();
    await focused("dialog button");
    assert.equal(await guide.getByRole("heading", { level: 3 }).count(), 5);
    assert.match(await guide.innerText(), /sin usar AWS ni Nova/);
    assert.ok(
      await guide.evaluate(
        (el) => el.scrollWidth <= el.clientWidth && el.scrollTop === 0,
      ),
    );
    if (width === 1280)
      assert.ok(
        await guide.evaluate((el) => el.scrollHeight <= el.clientHeight),
      );
    await guide.evaluate((el) => (el.scrollTop = el.scrollHeight));
    assert.ok(
      await button("Cerrar guía").evaluate(
        (el) => el.getBoundingClientRect().top >= 0,
      ),
    );
    await key("Escape");
    await focused(".help");
  }
  await page.setViewportSize({ width: 1366, height: 800 });
  await button("Guía rápida").click();
  await key("Control+Enter");
  await key("Escape");
  await focused(".help");
  await page.locator(".tabs button").first().focus();
  await key("ArrowRight");
  await focused(".tabs button:last-child");
  await key("Home");
  await focused(".tabs button:first-child");

  // Un archivo arrastrado no debe llegar al cargador interno de CodeMirror.
  let posts = 0;
  page.on("request", (request) => {
    if (request.method() === "POST") posts++;
  });
  const filename = page.getByLabel("Nombre del archivo");
  const original = await filename.inputValue();
  const sourceText = () => page.locator(".source .cm-content").textContent();
  const initialText = await sourceText();
  const drop = async (names, selector = ".source .cm-content") => {
    const dataTransfer = await page.evaluateHandle((names) => {
      const data = new DataTransfer();
      for (const name of names)
        data.items.add(
          new File(
            ["Transform: AWS::Serverless-2016-10-31\nResources: {}"],
            name,
          ),
        );
      return data;
    }, names);
    try {
      await page.dispatchEvent(selector, "dragover", { dataTransfer });
      // React puede confirmar el estado de dragover después de que dispatchEvent retorne.
      if (selector === ".source .cm-content")
        await page.locator(".drop-target").waitFor({ state: "visible" });
      assert.equal(
        await page.locator(".drop-target").count(),
        selector === ".source .cm-content" ? 1 : 0,
      );
      await page.dispatchEvent(selector, "drop", { dataTransfer });
      await absent(".drop-target");
    } finally {
      await dataTransfer.dispose();
    }
  };
  await drop(["demo.yml"], ".output");
  await drop(["uno.yml", "dos.yml"]);
  await page
    .getByRole("alert")
    .filter({ hasText: "un solo archivo" })
    .waitFor();
  await drop(["fichero.exe"]);
  await page.getByRole("alert").filter({ hasText: "Usa un archivo" }).waitFor();
  assert.equal(await filename.inputValue(), original);
  assert.equal(await sourceText(), initialText);
  await button("Ampliar editor").click();
  await page.locator("input[type=file]").setInputFiles({
    name: "invalid.tf",
    mimeType: "text/plain",
    buffer: Buffer.from([0xff]),
  });
  await page.getByRole("alert").filter({ hasText: "UTF-8" }).waitFor();
  assert.equal(await sourceText(), initialText);
  await key("Escape");
  await drop(["demo.yml"]);
  await page
    .getByRole("status")
    .filter({ hasText: "Archivo cargado · AWS SAM" })
    .waitFor();
  assert.equal(await filename.inputValue(), "demo.yml");
  assert.equal(
    await page.getByLabel("Lenguaje de infraestructura").inputValue(),
    "sam",
  );

  // Reproducir la carrera de lectura sin depender de la velocidad del disco.
  await page.evaluate(() => {
    const dataTransfer = new DataTransfer();
    const file = new File(["{}"], "tarde.json");
    const bytes = new TextEncoder().encode("{}").buffer;
    file.arrayBuffer = () =>
      new Promise((resolve) => {
        window.finishRead = () => resolve(bytes);
      });
    dataTransfer.items.add(file);
    document
      .querySelector(".source")
      .dispatchEvent(new DragEvent("drop", { dataTransfer, bubbles: true }));
  });
  await page.getByText("Leyendo archivo…").waitFor();
  assert.ok(
    await page.getByRole("button", { name: /Ejecutar auditoría/ }).isDisabled(),
  );
  await filename.fill("editado.yaml");
  await page.evaluate(async () => {
    window.finishRead();
    delete window.finishRead;
    await new Promise(requestAnimationFrame);
  });
  await page.getByText("Leyendo archivo…").waitFor({ state: "detached" });
  assert.equal(await filename.inputValue(), "editado.yaml");
  assert.equal(posts, 0);
  await page.getByRole("button", { name: /Terraform vulnerable/ }).click();

  const sent = page.waitForRequest(
    (request) =>
      request.url() === origin + "/api/audit" && request.method() === "POST",
  );
  await audit(9);
  const submitted = (await sent).postDataJSON().code;
  assert.ok(
    submitted.includes("PREFLIGHT_REDACTED") &&
      !submitted.includes("EXAMPLE_ONLY"),
  );
  const basis = page.locator(".transparency summary");
  await basis.first().press("Enter");
  assert.equal(await page.locator(".rule-group li").count(), 12);
  assert.equal(await page.locator(".rule-group button").count(), 9);
  await page.locator(".rule-group button").nth(1).press("Enter");
  await focused(".findings details:nth-of-type(2) summary");
  await basis.nth(1).click();
  await page.getByText(/En Terraform puedes ir/).waitFor();
  await button("Ver hallazgos (9)").press("Enter");
  await focused(".findings details:first-of-type summary");
  await key("Tab");
  await focused(".go-line");
  await key("Enter");
  await destination("SEC-001", 16);

  // Contraste de texto sobre fondos sólidos en el tema activo.
  async function contrast(selectors) {
    for (const selector of selectors) {
      const ratio = await page
        .locator(selector)
        .first()
        .evaluate((el) => {
          function luminance(color) {
            const [r, g, b] = color.match(/\d+/g).map((n) => {
              const x = Number(n) / 255;
              return x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
            });
            return 0.2126 * r + 0.7152 * g + 0.0722 * b;
          }
          const style = getComputedStyle(el);
          let ancestor = el;
          while (
            getComputedStyle(ancestor).backgroundColor === "rgba(0, 0, 0, 0)"
          ) {
            ancestor = ancestor.parentElement;
          }
          const fg = luminance(style.color),
            bg = luminance(getComputedStyle(ancestor).backgroundColor);
          return (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
        });
      assert.ok(ratio >= 4.5, selector + " " + ratio);
    }
  }
  await contrast([
    ".go-line",
    ".cm-gutters",
    ".finding-nav button:last-child",
    ".primary",
    ".source .tool",
    ".filebar select",
    ".tabs button[aria-pressed=true]",
    ".download",
    ".source-foot",
  ]);
  await key("Shift+F8");
  await destination("REL-001", 45);
  await key("F8");
  await destination("SEC-001", 16);
  await key("F8");
  await destination("SEC-002", 42);
  await key("Tab");
  await focused(".back-finding");
  await key("Enter");
  await focused(".findings details:nth-of-type(2)[open] summary");
  await key("Tab");
  await key("Enter");
  await page.keyboard.insertText("#");
  await page.locator(".stale").waitFor();
  await absent(
    ".audit-line, .audit-alert, .finding-nav, .go-line, .findings summary small",
  );
  await key("Control+z");
  await absent(".stale");
  await page.locator(".audit-alert").first().waitFor();

  await button("Ampliar editor").click();
  await page.locator(".output[inert]").waitFor({ state: "attached" });
  await key("Escape");
  await absent(".expanded");
  await page.locator(".tabs button").first().focus();
  await key("End");
  await focused(".tabs button:last-child");
  await button("Hallazgo siguiente").click();
  await destination("SEC-001", 16);
  await button("Volver al hallazgo SEC-001 · Línea 16").click();
  await focused(".findings details:first-of-type summary");

  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 688 });
    await page.locator(".findings details:nth-of-type(3) summary").click();
    await button("Ir a línea 28 en el editor · SEC-003").click();
    await destination("SEC-003", 28);
    await button("Hallazgo anterior").click();
    await destination("SEC-002", 42);
    await button("Volver al hallazgo SEC-002 · Línea 42").click();
    await focused(".findings details:nth-of-type(2) summary");
    await page.locator(".findings details:nth-of-type(3) summary").click();
  }

  await page.getByRole("button", { name: /SAM de alto costo/ }).click();
  await absent(".finding-nav");
  // Acciones de acceso directo con tacto emulado y teclado en móvil y tablet.
  for (const width of [320, 390, 768]) {
    await page.setViewportSize({ width, height: 688 });
    await button("Volver al editor").tap();
    await focused(".source .cm-content");
    await button("Ir a resultados").tap();
    await focused(".output");
    assert.ok(
      await page
        .locator(".source")
        .evaluate(
          (panel) =>
            panel.scrollWidth <= panel.clientWidth && panel.scrollLeft === 0,
        ),
      "El editor se desplaza lateralmente a " + width,
    );
    for (const label of [
      "Cargar archivo",
      "Auditar",
      "Ir a resultados",
      "Volver al editor",
    ]) {
      const rect = await button(label).boundingBox();
      assert.ok(
        rect &&
          rect.height >= 42 &&
          rect.x >= 0 &&
          rect.x + rect.width <= width,
        label,
      );
    }
  }
  await page.setViewportSize({ width: 320, height: 688 });
  await button("Auditar").tap();
  await focused(".output");
  assert.equal(await page.locator(".findings details").count(), 4);
  await basis.last().tap();
  assert.match(await basis.last().innerText(), /28\.475111/);
  assert.equal(await page.locator(".price-lines li").count(), 5);
  await page.getByText(/No incluye créditos/).waitFor();
  await contrast([".price-lines b", ".price-lines code"]);
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await basis.nth(1).tap();
  await contrast([".source-lines button", ".source-lines code"]);
  await button("Ir a línea 7 en el editor · E1").tap();
  await focused(".source .cm-content");
  await button("Volver a E1 · Línea 7").tap();
  await focused('[data-entry="E1"]');
  await button("Código").tap();
  assert.match(await page.locator(".proposal p").innerText(), /de 4 a 0/);
  await button("Primer cambio").press("Enter");
  await focused(".diff-code .changed");
  await contrast([
    ".diff-code .insert",
    ".diff-code .remove",
    ".diff-code .remove span",
    ".switch button",
    ".diff-summary button",
    ".editor-actions .primary",
  ]);
  const diff = await page.locator(".diff-code").ariaSnapshot();
  assert.match(diff, /Eliminada de la línea \d+/);
  assert.match(diff, /Añadida en la línea \d+/);
  await button("Código limpio").tap();
  await key("Tab");
  await focused(".proposal .download");
  await key("Tab");
  await focused('.proposal [aria-readonly="true"]');
  await button("Arquitectura").tap();
  await button("Ampliar diagrama").tap();
  await key("Tab");
  await key("Tab");
  await focused(".diagram");
  await page.getByText("Recursos en texto").tap();
  await contrast([".architecture summary", ".architecture li", ".caption"]);
  const graph = await page.locator(".architecture").ariaSnapshot();
  assert.match(graph, /img "Inventario de recursos"/);
  assert.match(graph, /listitem.*DynamoDB/);
  const ax = await page.context().newCDPSession(page);
  try {
    const { nodes } = await ax.send("Accessibility.getFullAXTree");
    assert.ok(
      nodes.some(
        (n) =>
          !n.ignored &&
          n.name?.value === "Inventario de recursos" &&
          n.description?.value.includes("DynamoDB"),
      ),
    );
    assert.ok(
      nodes.some(
        (n) =>
          !n.ignored &&
          n.role?.value === "status" &&
          n.properties.some(
            (prop) => prop.name === "live" && prop.value.value === "polite",
          ),
      ),
    );
  } finally {
    await ax.detach();
  }
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );

  await button("Resumen").tap();
  await button("Hallazgo anterior").click();
  await destination("PERF-001", 20);

  // Una declaración puede requerir revisión aunque no haya hallazgos.
  await page.getByRole("button", { name: /Auditar PreFlight/ }).click();
  await audit(0);
  await basis.nth(1).press("Enter");
  const search = page.getByRole("searchbox", { name: /Buscar evidencia/ });
  const entries = page.locator(".source-lines li");
  await button("Retención 7").tap();
  assert.equal(await entries.count(), 7);
  const postsBeforeFilter = posts;
  await search.fill("retentionindays");
  assert.equal(await entries.count(), 5);
  await search.fill("no-existe");
  await page
    .getByRole("status")
    .filter({ hasText: "Sin coincidencias" })
    .waitFor();
  assert.equal(await entries.count(), 0);
  await search.fill("");
  await button("Permisos 13").press("Enter");
  await contrast([
    '.source-filters button[aria-pressed="true"]',
    ".source-search input",
    ".source-count",
  ]);
  await search.fill("BedRock");
  assert.equal(await entries.count(), 2);
  assert.ok(
    (await entries.allInnerTexts()).every((text) =>
      text.includes("Fn::If(Allow, Deny)"),
    ),
  );
  await search.fill("E3");
  assert.match(await entries.innerText(), /SecureTransport=false/);
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await page.locator('[data-entry="E3"]').press("Enter");
  await focused(".source .cm-content");
  await page.getByRole("button", { name: /Volver a E3 / }).press("Enter");
  await focused('[data-entry="E3"]');
  assert.equal(await search.inputValue(), "E3");
  // Cambiar el filtro tras el salto no debe dejar sin destino el botón de regreso.
  await key("Enter");
  await focused(".source .cm-content");
  await button("Retención 7").tap();
  await page.getByRole("button", { name: /Volver a E3 / }).tap();
  await focused('[data-entry="E3"]');
  assert.equal(await search.inputValue(), "");
  assert.equal(await button("Todas 20").getAttribute("aria-pressed"), "true");
  assert.match(
    await page.locator(".sources").ariaSnapshot(),
    /searchbox "Buscar evidencia/,
  );
  await button("Todas 20").tap();
  await search.fill("e1");
  assert.equal(await entries.count(), 1);
  assert.match(await entries.innerText(), /AuditHistoryTable/);
  assert.equal(posts, postsBeforeFilter);
  const first = page.locator(".source-lines button").first();
  const line = Number((await first.innerText()).match(/\d+/)[0]);
  await first.press("Enter");
  await focused(".source .cm-content");
  await page.waitForFunction(
    (n) =>
      document.querySelector(".source .cm-activeLineGutter")?.textContent ===
      String(n),
    line,
  );
  await page.keyboard.insertText("#");
  await page.locator(".stale").waitFor();
  await absent(".source-lines button, .finding-nav");

  const Bucket = {
    Type: "AWS::S3::Bucket",
    Properties: { AccessControl: "PublicRead" },
  };
  await page.locator("input[type=file]").setInputFiles({
    name: "sample.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({ Resources: { Bucket } })),
  });
  await page
    .getByLabel("Nombre del archivo")
    .and(page.locator('[value="sample.json"]'))
    .waitFor();
  await audit(2);
  await page.emulateMedia({ forcedColors: "active" });
  await button("Hallazgo siguiente").click();
  await destination("SEC-004", 1);
  assert.equal(await page.locator(".audit-alert").count(), 1);
  await key("F8");
  await destination("SEC-005", 1);
  assert.deepEqual(errors, []);
  console.log(
    "Chrome local OK · archivos, teclado, tacto emulado, árbol de accesibilidad, contraste y colores forzados",
  );
} finally {
  await browser.close();
}
