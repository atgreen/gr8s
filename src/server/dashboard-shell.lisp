;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; One `gr8s dashboard' for gr8s's web UIs (podster-d33): a small page of tabs --
;;;; Headlamp, the Network view, Nodes, an Agent terminal and a REPL -- each the app
;;;; gr8s serves, in a same-origin frame. One loopback server and one unguessable session
;;;; token cover them all: the page at /ui/<token>/, Headlamp at /dashboard/<token>/,
;;;; the Network view at /network/<token>/, Nodes at /nodes/<token>/ and so on. Each frame keeps its state while
;;;; another tab is showing, and is loaded only once its tab is first opened, so the
;;;; Network view doesn't follow flows for a reader who never looks at them. The
;;;; cluster's DashboardTabs add tabs for its own apps, each from an origin of its own.
;;;; The bar's Stop button ends the dashboard process (podster-r44h).

(in-package #:gr8s.server)

(defparameter +dashboard-shell-html+
  "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<title>gr8s dashboard</title>
<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%231f6feb'/%3E%3Ctext x='16' y='22.5' text-anchor='middle' font-family='system-ui,sans-serif' font-size='17' font-weight='700' fill='white'%3Eg8%3C/text%3E%3C/svg%3E\">
<style>
:root { --bar: #f6f7f9; --line: #d9dde3; --text: #39414c; --muted: #6b7481; --accent: #1f6feb; }
@media (prefers-color-scheme: dark) {
  :root { --bar: #1d2026; --line: #343a44; --text: #d6dae0; --muted: #9aa3ae; --accent: #58a6ff; }
}
html, body { margin: 0; height: 100%; background: var(--bar); color: var(--text);
  font: 14px/1.4 system-ui, -apple-system, \"Segoe UI\", sans-serif; }
body { display: flex; flex-direction: column; }
nav { display: flex; align-items: stretch; gap: 4px; padding: 0 12px; height: 40px;
  border-bottom: 1px solid var(--line); flex: none; }
nav .name { align-self: center; font-weight: 600; margin-right: 12px; }
nav button { border: 0; background: none; color: var(--muted); font: inherit; padding: 0 12px;
  cursor: pointer; border-bottom: 2px solid transparent; }
nav button[aria-selected=\"true\"] { color: var(--text); border-bottom-color: var(--accent); }
nav button:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
nav button.stop { margin-left: auto; }
nav button.stop:hover { color: #cf222e; }
.bye { margin: auto; text-align: center; padding: 24px; }
.bye h1 { font-size: 40px; margin: 0 0 8px; }
.bye p { color: var(--muted); margin: 0; }
.bye code { color: var(--text); }
main { flex: 1; position: relative; }
iframe { position: absolute; inset: 0; width: 100%; height: 100%; border: 0; background: #fff; }
iframe[hidden] { display: none; }
</style>
</head>
<body>
<nav role=\"tablist\" aria-label=\"gr8s dashboard\">
  <span class=\"name\">gr8s</span>
  ~:{<button role=\"tab\" id=\"tab-~A\" aria-controls=\"frame-~:*~A\" data-src=\"~A\" data-traces=\"~A\">~A</button>~}
  <button class=\"stop\" id=\"stop\" title=\"Stop this gr8s dashboard\">Stop</button>
</nav>
<main>
  ~:{<iframe id=\"frame-~A\" title=\"~A\" referrerpolicy=\"no-referrer\" hidden></iframe>~}
</main>
<script>
const tabs = [...document.querySelectorAll('[role=tab]')];
function show(name) {
  const tab = tabs.find(t => t.id === 'tab-' + name) || tabs[0];
  for (const t of tabs) {
    const on = t === tab;
    const frame = document.getElementById(t.getAttribute('aria-controls'));
    t.setAttribute('aria-selected', on);
    frame.hidden = !on;
    // Load a tab's app the first time it is shown, then keep it.
    if (on && !frame.src) frame.src = t.dataset.src;
  }
  history.replaceState(null, '', '#' + tab.id.slice(4));
}
for (const t of tabs) t.addEventListener('click', () => show(t.id.slice(4)));
for (const f of document.querySelectorAll('iframe')) f.addEventListener('load', () => { f.dataset.loaded = '1'; });
// The Network tab opens a trace in the tab whose app shows them (a DashboardTab's
// spec.traces): {open: 'trace', traceId}. Its frame loads the app at that path.
window.addEventListener('message', (event) => {
  const network = document.getElementById('frame-network'), d = event.data;
  if (event.origin !== location.origin || !network || event.source !== network.contentWindow) return;
  if (!d || d.open !== 'trace' || typeof d.traceId !== 'string' || !/^[0-9a-f]{32}$/.test(d.traceId)) return;
  const tab = tabs.find(t => t.dataset.traces);
  if (!tab) return;
  const frame = document.getElementById(tab.getAttribute('aria-controls'));
  frame.src = tab.dataset.src + '?next=' + encodeURIComponent(tab.dataset.traces.split('{traceId}').join(d.traceId));
  show(tab.id.slice(4));
});
// The Network tab opens a resource in Headlamp: {open: 'headlamp', path: 'c/gr8s/...'}. Only
// that frame, on this page's own origin, is heard, and only a path inside the Headlamp tab.
window.addEventListener('message', (event) => {
  const network = document.getElementById('frame-network'), d = event.data;
  if (event.origin !== location.origin || !network || event.source !== network.contentWindow) return;
  if (!d || d.open !== 'headlamp' || typeof d.path !== 'string' || !/^c\\/[A-Za-z0-9._\\/-]+$/.test(d.path) || d.path.includes('..')) return;
  const tab = tabs.find(t => t.id === 'tab-headlamp');
  if (!tab) return;
  const frame = document.getElementById(tab.getAttribute('aria-controls'));
  const url = tab.dataset.src + d.path;
  if (frame.dataset.loaded) {
    show('headlamp');
    try {
      // Headlamp's router follows the history: navigate without reloading it.
      frame.contentWindow.history.pushState(null, '', url);
      frame.contentWindow.dispatchEvent(new PopStateEvent('popstate'));
      return;
    } catch (error) { /* fall through and load it there */ }
  }
  frame.src = url;
  show('headlamp');
});
// Stop ends the process. Once it has said yes it is gone, so this page says goodbye itself.
document.getElementById('stop').addEventListener('click', async () => {
  if (!confirm('Stop the gr8s dashboard? Its Agent and REPL sessions end too.')) return;
  let response = null;
  try {
    response = await fetch(location.pathname.replace(/\\/?$/, '/') + 'stop', {method: 'POST'});
  } catch (error) { /* gone already */ }
  if (response && !response.ok) { alert('The dashboard would not stop: HTTP ' + response.status); return; }
  document.title = 'gr8s dashboard stopped';
  document.body.innerHTML = '<div class=\"bye\"><h1>Bye &#x1F44B;</h1>' +
    '<p>The gr8s dashboard has stopped. Close this tab, or run <code>gr8s dashboard</code> to start it again.</p></div>';
});
show(location.hash.slice(1) || '~A');
</script>
</body>
</html>"
  "The dashboard page: a tab per (name src label) and a frame per (name label), then the
tab shown first.")

(defun dashboard-shell-html (tabs initial)
  "The dashboard page for TABS, each (name src label &optional traces), showing INITIAL
first. TRACES is the path in the tab's app that shows one trace, with {traceId} in it.
Every field is escaped: a DashboardTab's title and paths come from the cluster."
  (let ((tabs (mapcar (lambda (tab)
                        (destructuring-bind (name src label &optional traces) tab
                          (mapcar #'hunchentoot:escape-for-html (list name src (or traces "") label))))
                      tabs)))
    (format nil +dashboard-shell-html+
            (mapcar (lambda (tab) (list (first tab) (second tab) (third tab) (fourth tab))) tabs)
            (mapcar (lambda (tab) (list (first tab) (fourth tab))) tabs)
            (hunchentoot:escape-for-html initial))))

(defclass gr8s-dashboard-acceptor (dashboard-command-acceptor)
  ((shell-path :initarg :shell-path :reader gr8s-dashboard-shell-path)
   (tabs :initarg :tabs :reader gr8s-dashboard-tabs)
   ;; The Nodes tab (dashboard-nodes.lisp): the cluster it reaches, served under NODES-BASE.
   (nodes :initarg :nodes :initform nil :reader gr8s-dashboard-nodes)
   (nodes-base :initarg :nodes-base :initform nil :reader gr8s-dashboard-nodes-base)
   ;; The REPL tab (dashboard-lisp.lisp), served under LISP-BASE.
   (lisp :initarg :lisp :initform nil :reader gr8s-dashboard-lisp)
   (lisp-base :initarg :lisp-base :initform nil :reader gr8s-dashboard-lisp-base)
   ;; The Agent tab (dashboard-agent.lisp), served under AGENT-BASE.
   (agent :initarg :agent :initform nil :reader gr8s-dashboard-agent)
   (agent-base :initarg :agent-base :initform nil :reader gr8s-dashboard-agent-base)
   ;; The Network tab (dashboard-network.lisp), served under NETWORK-BASE.
   (network :initarg :network :initform nil :reader gr8s-dashboard-network)
   (network-base :initarg :network-base :initform nil :reader gr8s-dashboard-network-base)
   ;; The cluster's DashboardTabs' apps, each on its own origin (dashboard-apps.lisp).
   (apps :initarg :apps :initform nil :reader gr8s-dashboard-apps)
   ;; () -> asks the process to stop, for the Stop button; NIL offers none.
   (stop-fn :initarg :stop-fn :initform nil :reader gr8s-dashboard-stop-fn))
  (:documentation "The loopback server of `gr8s dashboard': the tabbed page and its tabs' apps."))

(defmethod hunchentoot:acceptor-dispatch-request ((acceptor gr8s-dashboard-acceptor) request)
  (let ((path (hunchentoot:script-name request))
        (shell (gr8s-dashboard-shell-path acceptor)))
    (cond
      ((or (string= path shell) (string= path (string-right-trim "/" shell)))
       (setf (hunchentoot:content-type*) "text/html; charset=utf-8"
             (hunchentoot:header-out :cache-control) "no-store"
             ;; The page's URL holds the session token; no frame may learn it.
             (hunchentoot:header-out :referrer-policy) "no-referrer")
       (let ((tabs (append (gr8s-dashboard-tabs acceptor)
                           (and (gr8s-dashboard-apps acceptor)
                                (dashboard-apps-tabs (gr8s-dashboard-apps acceptor))))))
         (dashboard-shell-html tabs (first (first tabs)))))
      ((and (gr8s-dashboard-stop-fn acceptor) (string= path (concatenate 'string shell "stop")))
       (dashboard-stop-request acceptor request))
      ((and (gr8s-dashboard-network-base acceptor)
            (uiop:string-prefix-p (gr8s-dashboard-network-base acceptor) path))
       (dashboard-network-dispatch (gr8s-dashboard-network acceptor) (gr8s-dashboard-network-base acceptor) request))
      ((and (gr8s-dashboard-nodes-base acceptor)
            (uiop:string-prefix-p (gr8s-dashboard-nodes-base acceptor) path))
       (dashboard-nodes-dispatch (gr8s-dashboard-nodes acceptor) (gr8s-dashboard-nodes-base acceptor) request))
      ((and (gr8s-dashboard-lisp-base acceptor)
            (uiop:string-prefix-p (gr8s-dashboard-lisp-base acceptor) path))
       (dashboard-lisp-dispatch (gr8s-dashboard-lisp acceptor) (gr8s-dashboard-lisp-base acceptor) request))
      ((and (gr8s-dashboard-agent-base acceptor)
            (uiop:string-prefix-p (gr8s-dashboard-agent-base acceptor) path))
       (dashboard-agent-dispatch (gr8s-dashboard-agent acceptor) (gr8s-dashboard-agent-base acceptor) request))
      (t (call-next-method)))))

(defparameter +dashboard-stop-delay-seconds+ 0.5
  "How long a stop waits, so the page hears its answer before the server goes.")

(defun dashboard-stop-request (acceptor request)
  "Stop the dashboard for its page's Stop button: a POST under the session token, from the
page itself, not another site's. The answer goes first; the stop follows."
  (setf (hunchentoot:content-type*) "text/plain")
  (let ((origin (hunchentoot:header-in :origin request)))
    (cond ((not (eq :post (hunchentoot:request-method request)))
           (setf (hunchentoot:return-code*) hunchentoot:+http-method-not-allowed+
                 (hunchentoot:header-out :allow) "POST")
           "POST to stop the dashboard")
          ((and origin (string/= origin (format nil "http://~A" (hunchentoot:header-in :host request))))
           (setf (hunchentoot:return-code*) hunchentoot:+http-forbidden+)
           "only the dashboard's own page may stop it")
          (t
           (let ((stop (gr8s-dashboard-stop-fn acceptor)))
             (bt:make-thread (lambda () (sleep +dashboard-stop-delay-seconds+) (funcall stop))
                             :name "gr8s dashboard stop"))
           (setf (hunchentoot:return-code*) hunchentoot:+http-accepted+)
           "stopping"))))
