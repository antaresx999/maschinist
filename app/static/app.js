"use strict";
document.documentElement.classList.add("js");
// Maschinist: Rückfragen vor dem Löschen, Rechte-Tabelle in der Benutzerverwaltung.

document.addEventListener("submit", (e) => {
  const form = e.target.closest("form[data-confirm]");
  if (form && !confirm(form.dataset.confirm)) e.preventDefault();
});

// Administratoren dürfen alles: Die Rechte je Modul sind dann ohne Wirkung und werden ausgegraut.
const role = document.querySelector("select[data-role]");
if (role) {
  const table = document.querySelector("[data-rights]");
  const note = document.querySelector("[data-admin-note]");
  const sync = () => {
    const admin = role.value === "admin";
    table.classList.toggle("off", admin);
    note.hidden = !admin;
  };
  role.addEventListener("change", sync);
  sync();
}

// Das Benutzermenü schliesst sich bei einem Klick daneben.
document.addEventListener("click", (e) => {
  document.querySelectorAll("details.usermenu[open]").forEach((d) => {
    if (!d.contains(e.target)) d.removeAttribute("open");
  });
});

// Aufklappbare Bereiche merken sich, ob sie offen waren (in diesem Browser).
document.querySelectorAll("details[data-remember]").forEach((box) => {
  const key = "offen-" + box.dataset.remember;
  try {
    const stored = localStorage.getItem(key);
    if (stored !== null) box.open = stored === "1";
  } catch (e) { /* ohne Speicher gilt die Vorgabe */ }
  box.addEventListener("toggle", () => { try { localStorage.setItem(key, box.open ? "1" : "0"); } catch (e) { /* dito */ } });
});

// Rückmeldungen: Eine gelungene geht nach ein paar Sekunden von selbst, jede lässt sich schliessen.
document.querySelectorAll("[data-toast]").forEach((toast) => {
  const leave = () => { toast.classList.add("leaving"); setTimeout(() => { toast.hidden = true; }, 260); };
  const close = toast.querySelector("[data-toast-close]");
  if (close) { close.hidden = false; close.addEventListener("click", leave); }
  if (toast.dataset.toast === "geht") setTimeout(leave, 7000);
});
