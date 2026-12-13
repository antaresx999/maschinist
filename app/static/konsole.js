"use strict";
// Textkonsole: zeigt die Ausgabe der Konsole in einem Terminal (xterm.js) und schickt, was getippt wird, an Maschinist.
(function () {
  const box = document.getElementById("terminal");
  if (!box || typeof Terminal === "undefined") return;
  const note = document.getElementById("konsole-meldung");
  const badge = document.getElementById("konsole-stand");
  const choice = document.getElementById("konsole-groesse");
  const text = (name) => box.dataset["text" + name] || "";
  let live = box.dataset.live === "1";

  // Grösse: «passend zum Fenster» (Vorgabe) oder eine feste. Die Wahl bleibt in diesem Browser gemerkt.
  const AUTO = "fenster";
  const measure = document.getElementById("konsole-mass");
  let size = AUTO;
  try { size = localStorage.getItem("konsole-groesse") || size; } catch (e) { /* ohne Speicher gilt die Vorgabe */ }
  if (![...choice.options].some((o) => o.value === size)) size = AUTO;
  choice.value = size;
  const dims = (value) => (value === AUTO ? [80, 24] : value.split("x").map(Number));
  const term = new Terminal({
    cols: dims(size)[0], rows: dims(size)[1], scrollback: 5000, cursorBlink: live, disableStdin: !live,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace', fontSize: 14,
  });
  term.open(box);
  // So viele Spalten und Zeilen, wie neben und unter dem Anfang der Konsole ins Fenster passen – nie weniger als 80 × 24.
  const fit = () => {
    const screen = box.querySelector(".xterm-screen");
    const drawn = screen ? screen.getBoundingClientRect() : null;
    if (!drawn || !drawn.width || !drawn.height) return;
    const cell = [drawn.width / term.cols, drawn.height / term.rows];
    const style = getComputedStyle(box);
    const wide = box.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - 16;   // Platz für die Bildlaufleiste
    const top = box.getBoundingClientRect().top + window.scrollY;
    const high = window.innerHeight - top - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom) - 14;
    const cols = Math.max(80, Math.floor(wide / cell[0]));
    const rows = Math.max(24, Math.floor(high / cell[1]));
    if (cols !== term.cols || rows !== term.rows) term.resize(cols, rows);
  };
  const apply = () => {
    if (choice.value === AUTO) fit(); else term.resize(dims(choice.value)[0], dims(choice.value)[1]);
    measure.textContent = term.cols + " × " + term.rows;
  };
  apply();
  choice.addEventListener("change", () => {
    apply();
    try { localStorage.setItem("konsole-groesse", choice.value); } catch (e) { /* dito */ }
    term.focus();
  });
  let settle = 0;
  window.addEventListener("resize", () => {
    clearTimeout(settle);
    settle = setTimeout(() => { if (choice.value === AUTO) apply(); }, 150);
  });

  const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const say = (message) => { note.textContent = message; };
  const ended = () => {
    live = false;
    term.options.disableStdin = true;
    term.options.cursorBlink = false;
    badge.textContent = text("Off");
    badge.className = "tag grey";
    document.querySelectorAll("[data-taste], #konsole-stty").forEach((b) => { b.disabled = true; });
  };

  // Ausgabe: ein Ereignisstrom. Bricht er ab, verbindet sich der Browser von selbst neu und bekommt, was ihm fehlt.
  const source = new EventSource(box.dataset.strom);
  source.addEventListener("neu", () => term.reset());
  source.addEventListener("daten", (e) => { term.write(bytes(e.data)); say(""); });
  source.addEventListener("ende", () => { source.close(); ended(); say(text("Ended")); });
  source.onerror = () => { if (source.readyState !== EventSource.CLOSED) say(text("Lost")); };

  // Eingabe: gesammelt und der Reihe nach geschickt, damit nichts die Reihenfolge verliert.
  const encoder = new TextEncoder();
  let waiting = [];
  let sending = false;
  const flush = async () => {
    if (sending || !waiting.length) return;
    sending = true;
    const parts = waiting;
    waiting = [];
    const body = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    parts.reduce((at, p) => { body.set(p, at); return at + p.length; }, 0);
    try {
      const answer = await fetch(box.dataset.eingabe, {
        method: "POST", body, credentials: "same-origin",
        headers: { "Content-Type": "application/octet-stream", "X-CSRF-Token": box.dataset.csrf },
      });
      if (!answer.ok) say(text("Noinput"));
    } catch (e) {
      say(text("Noinput"));
    }
    sending = false;
    flush();
  };
  const send = (data) => {
    if (!live) return;
    for (let at = 0; at < data.length; at += 2048) waiting.push(data.subarray(at, at + 2048));
    flush();
  };
  term.onData((data) => send(encoder.encode(data)));
  term.onBinary((data) => send(Uint8Array.from(data, (c) => c.charCodeAt(0))));
  document.querySelectorAll("[data-taste]").forEach((button) => {
    button.addEventListener("click", () => { send(bytes(button.dataset.taste)); term.focus(); });
  });
  // Eine serielle Konsole erfährt die Grösse des Fensters nicht von selbst: Auf Knopfdruck tippt Maschinist sie der
  // Shell des Servers als Befehl ein.
  const tell = document.getElementById("konsole-stty");
  if (tell) {
    tell.addEventListener("click", () => {
      send(encoder.encode("stty rows " + term.rows + " cols " + term.cols + "\r"));
      term.focus();
    });
  }
  if (live) term.focus();
})();
