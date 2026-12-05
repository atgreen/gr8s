;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Adding a node by pasting one command (podster-97em). POST a NodeJoin naming the
;;;; node to /apis/gr8s.io/v1/nodejoins and the answer's status.command is a script
;;;; to run as root on the new machine: it downloads this cluster's own release, checks
;;;; every file against a digest the cluster already holds -- the executable against
;;;; the one this process runs from, install.sh and the lifecycle scripts against the
;;;; digests built into it -- and runs install.sh as an agent with a single-use join
;;;; token bound to that name, kept in a 0600 file and never on a command line.
;;;;
;;;; Nothing is stored but the token's record, so a NodeJoin is create-only, like a
;;;; TokenRequest, and whoever may create nodejoins.gr8s.io may add nodes. A create is
;;;; a write, so in HA a follower carries it to the leader, which mints the token and
;;;; publishes it for every member. The command fits machines of the control plane's
;;;; architecture, since that is the executable whose digest the cluster knows.

(in-package #:gr8s.server)

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defun release-script-text (name)
    "The text of NAME at the system's root, read when this file is compiled."
    (uiop:read-file-string (merge-pathnames (concatenate 'string "../../" name)
                                            (or *compile-file-truename* *load-truename*)))))

(defparameter +node-join-scripts+
  (mapcar (lambda (entry)
            (list (first entry)
                  (ironclad:byte-array-to-hex-string
                   (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes (second entry))))))
          (list (list "install.sh" #.(release-script-text "install.sh"))
                (list "gr8s-killall.sh" #.(release-script-text "gr8s-killall.sh"))
                (list "gr8s-uninstall.sh" #.(release-script-text "gr8s-uninstall.sh"))))
  "The scripts a joining machine fetches from the release's tag, each (name sha256), the
digest of the text this build was made from.")

(defparameter +node-join-source-base+ "https://raw.githubusercontent.com/atgreen/gr8s"
  "Where a release's scripts are fetched from, by tag.")

(defparameter +node-join-ttl-seconds+ 3600
  "How long a join command works when the NodeJoin doesn't say.")

(defparameter +node-join-ttl-range+ '(60 86400)
  "The shortest and longest lifetime a NodeJoin may ask for, in seconds.")

(defun release-version-p (version)
  "Whether VERSION names a published gr8s release, v1.37.2-gr8s.N, rather than a build."
  (and (stringp version) (cl-ppcre:scan "^v[0-9]+\\.[0-9]+\\.[0-9]+-gr8s\\.[0-9]+$" version) t))

(defun host-release-architecture ()
  "This machine's architecture as releases name it, or NIL for one they don't cover."
  (let ((type (machine-type)))
    (cond ((member type '("X86-64" "X86_64" "AMD64") :test #'string-equal) "amd64")
          ((member type '("ARM64" "AARCH64") :test #'string-equal) "arm64"))))

(defvar *own-executable-sha256* nil
  "The SHA-256 of the executable this process runs from, once read.")

(defun own-executable-sha256 ()
  "The SHA-256 of the executable this process runs from. /proc/self/exe stays the file
that was started even once an upgrade has replaced it on disk."
  (or *own-executable-sha256*
      (setf *own-executable-sha256*
            (ironclad:byte-array-to-hex-string
             (ironclad:digest-file :sha256 "/proc/self/exe")))))

(defun node-join-command (&key node-name token ca-pin servers version architecture executable-sha256
                               (scripts +node-join-scripts+)
                               (release-base gr8s.controllers::+gr8s-release-base+)
                               (source-base +node-join-source-base+))
  "The script that joins a machine as NODE-NAME: fetch VERSION's ARCHITECTURE executable
and SCRIPTS, check each against its digest before anything runs, then have install.sh
start the agent against SERVERS with TOKEN and the CA pinned to CA-PIN. It is one
sh -c '...' to paste as root, so it holds no single quote: every value in it is a
checked word."
  (let ((servers (format nil "~{~A~^,~}" servers)))
    (unless (and (dns-subdomain-p node-name)
                 (gr8s.security::valid-node-name-p node-name))
      (error "~S can't name a node" node-name))
    (gr8s.security::split-join-token token)
    (dolist (word (list servers version release-base source-base))
      (unless (gr8s.controllers::shell-safe-word-p word)
        (error "~S can't be put in a join command" word)))
    (dolist (digest (list* ca-pin executable-sha256 (mapcar #'second scripts)))
      (unless (and (stringp digest) (= 64 (length digest)) (every (lambda (c) (digit-char-p c 16)) digest))
        (error "~S is not a SHA-256 digest" digest)))
    (format nil "sh -c '
set -eu
umask 077
case \"$(uname -m)\" in
  ~A) ;;
  *) echo \"gr8s: this command joins ~A machines, like the control plane; this one is $(uname -m)\" >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap \"rm -rf $work\" EXIT
cd \"$work\"
curl -fsSL --retry 5 -o gr8s ~A/~A/gr8s-linux-~A
for script in~{ ~A~}; do
  curl -fsSL --retry 5 -o \"$script\" ~A/~A/\"$script\"
done
sha256sum -c --quiet - <<SUMS
~A  gr8s
~:{~A  ~A~%~}SUMS
chmod 755 gr8s
printf %s ~A > join-token
INSTALL_GR8S_MODE=agent INSTALL_GR8S_BINARY=\"$work/gr8s\" INSTALL_GR8S_TOKEN_FILE=\"$work/join-token\" \\
  INSTALL_GR8S_EXEC_ARGS=\"agent --server ~A --node-name ~A --ca-pin ~A --state-directory /var/lib/gr8s/agent\" \\
  sh install.sh
echo \"gr8s: ~A has joined the cluster\"
'
"
            (if (equal architecture "amd64") "x86_64|amd64" "aarch64|arm64") architecture
            release-base version architecture
            (mapcar #'first scripts) source-base version
            executable-sha256
            (mapcar (lambda (script) (list (second script) (first script))) scripts)
            token servers node-name ca-pin node-name)))

(defun make-node-join-fn (store pki endpoints-function &key (version (gr8s.foundation::kubernetes-git-version)))
  "The function the API answers a NodeJoin with: given a node name and a lifetime, it
mints the token and returns the NodeJoin's status, or signals a KUBERNETES-ERROR when
this control plane can't write a command a machine could run. ENDPOINTS-FUNCTION gives
the host:port endpoints a machine is told to reach, as for Cluster API's machines."
  (lambda (node-name ttl)
    (let ((architecture (host-release-architecture))
          (servers (funcall endpoints-function)))
      (unless (release-version-p version)
        (core-resource-error 409 "Conflict"
                             "this control plane runs ~A, a development build: only a released gr8s can be downloaded by a new node"
                             version))
      (unless architecture
        (core-resource-error 409 "Conflict" "gr8s publishes no release for this control plane's architecture"))
      (unless servers
        (core-resource-error 409 "Conflict"
                             "gr8s knows no endpoint a new node can reach; serve with --node-address or --cluster-api-endpoint"))
      (let* ((token (gr8s.security::create-join-token pki node-name :ttl ttl))
             (command (node-join-command :node-name node-name :token token
                                         :ca-pin (gr8s.security::cluster-pki-ca-fingerprint pki)
                                         :servers servers :version version :architecture architecture
                                         :executable-sha256 (own-executable-sha256))))
        ;; In HA, publish the token now, so whichever member the machine reaches knows it.
        (when (gr8s.store::pod-store-consensus-commit-fn store)
          (gr8s.resources::publish-local-join-tokens store pki))
        (core-object "command" command
                     "expiresAt" (gr8s.controllers::cm-rfc3339 (+ (get-universal-time) ttl))
                     "version" version "architecture" architecture
                     "servers" (coerce servers 'vector))))))

(defun serve-node-join-request (store method join-fn)
  "Answer POST /apis/gr8s.io/v1/nodejoins: mint a join command for metadata.name with
JOIN-FN, unless a Node already has that name."
  (unless (eql method :post)
    (core-resource-error 405 "MethodNotAllowed" "NodeJoins can only be created"))
  (unless join-fn
    (core-resource-error 404 "NotFound" "this API server can't mint join commands"))
  (let* ((object (gr8s.apiserver::request-json-object))
         (metadata (gethash "metadata" object))
         (name (and (hash-table-p metadata) (gethash "name" metadata)))
         (spec (let ((spec (gethash "spec" object))) (if (hash-table-p spec) spec (core-object))))
         (ttl (gethash "ttlSeconds" spec +node-join-ttl-seconds+)))
    (unless (member (gethash "kind" object "NodeJoin") '("NodeJoin") :test #'equal)
      (core-resource-error 400 "BadRequest" "Expected NodeJoin"))
    (unless (and (stringp name) (dns-subdomain-p name)
                 (gr8s.security::valid-node-name-p name))
      (core-resource-error 422 "Invalid" "metadata.name must be a node name: lowercase letters, digits, - and ."))
    (destructuring-bind (shortest longest) +node-join-ttl-range+
      (unless (and (integerp ttl) (<= shortest ttl longest))
        (core-resource-error 422 "Invalid" "spec.ttlSeconds must be from ~D to ~D" shortest longest)))
    (when (ignore-errors (gr8s.controllers::get-node store name))
      (core-resource-error 409 "AlreadyExists" "a node named ~A is already in the cluster" name))
    (let ((status (funcall join-fn name ttl)))
      (gr8s.apiserver::json-response
       (core-object "apiVersion" "gr8s.io/v1" "kind" "NodeJoin"
                    "metadata" (core-object "name" name)
                    "spec" (core-object "ttlSeconds" ttl)
                    "status" status)
       201))))
