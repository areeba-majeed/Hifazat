// Hifazat front-end helpers: password eye toggle, strength meter, top-right toast notifications,
// upload dropzone, copy button. Loaded as an external file because the Content-Security-Policy
// forbids inline scripts. No data leaves the browser; nothing here touches the backend.
(function () {
  "use strict";
  var SVG = function (p) {
    return '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + p + "</svg>";
  };
  var EYE = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  var EYE_OFF = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
  var ICONS = {
    ok: SVG('<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>'),
    err: SVG('<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>'),
    warn: SVG('<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>'),
    info: SVG('<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>')
  };
  var CLOSE = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';

  /* ---------------- toasts ---------------- */
  function stack() { return document.getElementById("toast-stack"); }

  function dismiss(t) {
    if (!t || t.classList.contains("leaving")) return;
    t.classList.add("leaving");
    t.addEventListener("animationend", function () { if (t.parentNode) t.parentNode.removeChild(t); });
    setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, 600);
  }

  function wire(t) {
    var close = t.querySelector(".toast-close");
    if (close) close.addEventListener("click", function () { dismiss(t); });
    var bar = t.querySelector(".toast-bar");
    // The progress bar IS the timer: it pauses while hovered, and removes the toast when it runs out.
    if (bar) bar.addEventListener("animationend", function () { dismiss(t); });
  }

  // Build a toast from script (text only, never HTML, so nothing can be injected).
  function toast(kind, title, message, sticky) {
    var s = stack(); if (!s) return;
    var t = document.createElement("div");
    t.className = "toast " + kind + (sticky ? " sticky" : "");
    t.setAttribute("role", kind === "err" || kind === "warn" ? "alert" : "status");
    var ic = document.createElement("span"); ic.className = "toast-icon"; ic.innerHTML = ICONS[kind] || ICONS.info;
    var body = document.createElement("div"); body.className = "toast-body";
    var st = document.createElement("strong"); st.textContent = title;
    var p = document.createElement("p"); p.textContent = message || "";
    body.appendChild(st); body.appendChild(p);
    var cb = document.createElement("button"); cb.type = "button"; cb.className = "toast-close"; cb.setAttribute("aria-label", "Dismiss notification"); cb.innerHTML = CLOSE;
    t.appendChild(ic); t.appendChild(body); t.appendChild(cb);
    if (!sticky) { var bar = document.createElement("span"); bar.className = "toast-bar"; t.appendChild(bar); }
    s.appendChild(t); wire(t);
    return t;
  }
  window.hifazatToast = toast;

  /* ---------------- password fields ---------------- */
  function addToggle(input) {
    var wrap = document.createElement("span");
    wrap.className = "pw-wrap";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);

    var btn = document.createElement("button");
    btn.type = "button";                 // never submits the form
    btn.className = "pw-toggle";
    btn.setAttribute("aria-label", "Show password");
    btn.setAttribute("aria-pressed", "false");
    btn.innerHTML = EYE;
    btn.addEventListener("click", function () {
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.innerHTML = show ? EYE_OFF : EYE;
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
      btn.setAttribute("aria-pressed", String(show));
      input.focus();
    });
    wrap.appendChild(btn);
  }

  function addMeter(input) {
    var wrap = input.parentNode;                       // .pw-wrap
    var meter = document.createElement("span"); meter.className = "pw-meter";
    var fill = document.createElement("i"); meter.appendChild(fill);
    var hint = document.createElement("span"); hint.className = "pw-hint"; hint.textContent = "Use 12+ characters";
    wrap.parentNode.insertBefore(meter, wrap.nextSibling);
    meter.parentNode.insertBefore(hint, meter.nextSibling);
    input.addEventListener("input", function () {
      var v = input.value, score = 0;
      if (v.length >= 12) score++;
      if (v.length >= 16) score++;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
      if (/\d/.test(v)) score++;
      if (/[^A-Za-z0-9]/.test(v)) score++;
      if (v.length < 12) score = Math.min(score, 1);
      var levels = [["0%", "#e6e8f2", "Use 12+ characters"], ["20%", "#e11d48", "Too short / weak"], ["40%", "#f97316", "Weak"],
                    ["60%", "#d97706", "Okay"], ["80%", "#65a30d", "Strong"], ["100%", "#059669", "Excellent"]];
      var l = levels[v ? Math.max(1, score) : 0];
      fill.style.width = l[0]; fill.style.background = l[1]; hint.textContent = l[2];
    });
  }

  /* ---------------- upload dropzones ---------------- */
  function initDropzone(dz) {
    var input = dz.querySelector('input[type="file"]');
    var name = dz.querySelector(".dz-name");
    if (!input || !name) return;
    var original = name.textContent;
    input.addEventListener("change", function () {
      if (input.files && input.files.length) { name.textContent = input.files[0].name; dz.classList.add("has-file"); }
      else { name.textContent = original; dz.classList.remove("has-file"); }
    });
    ["dragenter", "dragover"].forEach(function (ev) { dz.addEventListener(ev, function () { dz.classList.add("drag"); }); });
    ["dragleave", "drop"].forEach(function (ev) { dz.addEventListener(ev, function () { dz.classList.remove("drag"); }); });
  }

  /* ---------------- copy button ---------------- */
  function initCopy(btn) {
    btn.addEventListener("click", function () {
      var src = document.getElementById(btn.getAttribute("data-copy-target"));
      if (!src) return;
      var text = src.textContent.trim();
      var done = function () { toast("ok", "Copied", "The link is on your clipboard."); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { fallback(text, done); });
      else fallback(text, done);
    });
  }
  function fallback(text, done) {
    var ta = document.createElement("textarea"); ta.value = text; ta.setAttribute("readonly", ""); ta.className = "sr-copy";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (e) { toast("err", "Copy failed", "Select the link and copy it manually."); }
    document.body.removeChild(ta);
  }

  /* ---------------- flash messages across redirects (client side only) ---------------- */
  function flash() {
    var key = "hifazat_flash", path = location.pathname, v = null;
    try { v = sessionStorage.getItem(key); } catch (e) { return; }
    if (path === "/login") {
      try { sessionStorage.removeItem(key); } catch (e) {}
      if (v === "logout") toast("info", "Signed out", "You have been signed out safely. See you soon!");
    } else if (path === "/dashboard" && v === "login") {
      try { sessionStorage.removeItem(key); } catch (e) {}
      var who = document.body.getAttribute("data-user");
      toast("ok", "Signed in", who ? "Welcome back, " + who + "." : "Welcome back.");
    }
  }
  function setFlash(v) { try { sessionStorage.setItem("hifazat_flash", v); } catch (e) {} }

  function init() {
    var fields = document.querySelectorAll('input[type="password"]');
    for (var i = 0; i < fields.length; i++) { addToggle(fields[i]); if (fields[i].hasAttribute("data-meter")) addMeter(fields[i]); }

    var toasts = document.querySelectorAll(".toast");
    for (var t = 0; t < toasts.length; t++) wire(toasts[t]);

    var zones = document.querySelectorAll(".dropzone");
    for (var z = 0; z < zones.length; z++) initDropzone(zones[z]);
    var copies = document.querySelectorAll("[data-copy-target]");
    for (var c = 0; c < copies.length; c++) initCopy(copies[c]);

    var forms = document.querySelectorAll("form");
    for (var j = 0; j < forms.length; j++) {
      forms[j].addEventListener("submit", function (e) {
        var f = e.target;
        // Re-hide passwords before submit so the browser doesn't offer to save them as plain text fields.
        var shown = f.querySelectorAll(".pw-wrap input");
        for (var k = 0; k < shown.length; k++) shown[k].type = "password";
        var action = f.getAttribute("action");
        if (action === "/login") setFlash("login");
        if (action === "/logout") setFlash("logout");
        var confirmMsg = f.getAttribute("data-confirm");
        if (confirmMsg && !window.confirm(confirmMsg)) { e.preventDefault(); return; }
        var busy = f.getAttribute("data-busy");
        if (busy) {
          toast("info", "Please wait", busy, true);
          var b = f.querySelector("button:not([type])"); if (b) b.classList.add("loading");
        }
      });
    }
    flash();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
