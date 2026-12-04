;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Validate gr8.gr8s.io/v1alpha1 Gr8Run (multigr8-1uy.1): a gr8 run declared to
;;;; gr8s, so gr8s, not each client, builds what fences it. gr8 on a laptop and
;;;; multigr8 in a cluster both create one for a Pod they made; gr8s turns its
;;;; policy into the ClusterNetworkPolicy, SandboxProfile, SecurityProfile and
;;;; credential Secrets gr8's client builds today. The policy is gr8's policy file,
;;;; less what is the host's alone: no run.before or run.after, no desktop, no
;;;; resources, and no credential read from the host (from:). A Gr8Run is readable
;;;; by whoever may read the namespace, so it holds no secret: a credential names a
;;;; Secret in the namespace, and gr8s mints the sandbox's stand-in from it.

(in-package #:gr8s.resources)

(defparameter +gr8run-policy-fields+
  '("hosts" "refuse" "hide" "credentials" "home" "env" "egress"))

(defparameter +gr8run-credential-fields+
  '("secretRef" "keySecretRef" "knownHostsSecretRef" "hosts" "header" "template" "env"
    "prefix" "ttl" "kind" "user" "ports" "namespaces" "paths" "methods" "readPaths" "login"))

(defparameter +gr8run-credential-kinds+ '("clientCertificate" "sshKey" "signingKey"))

(defparameter +gr8run-max-hosts+ 600
  "The most hosts a Gr8Run's policy may list (podster-7if2).")

(defparameter +gr8run-logins+
  '(("claude" :inject-hosts ("api.anthropic.com" "mcp-proxy.anthropic.com")
              :refresh-hosts ("platform.claude.com") :refresh-path "/v1/oauth/token"
              :allow ("downloads.claude.ai"))
    ("codex" :inject-hosts ("chatgpt.com")
             :refresh-hosts ("auth.openai.com") :refresh-path "/oauth/token"))
  "The OAuth logins a Gr8Run credential may name (multigr8-1uy.15), as gr8's presetLogins
has them (internal/client/logins.go): the hosts its access token goes to, as
authorization: Bearer, its token endpoint, and hosts it reaches with no token. The
login's Secret holds accessToken, refreshToken and expiresAt, as gr8 --login's does.
Claude Code sends its login to mcp-proxy.anthropic.com too, for claude.ai's MCP
connectors (podster-eaiw).")

(defun gr8run-login (name)
  "The plist of login NAME, or NIL for one gr8s doesn't know."
  (cdr (assoc name +gr8run-logins+ :test #'equal)))

(defun gr8run-login-hosts (name)
  "Every host login NAME's run reaches: where its token goes, its token endpoint, and
its other hosts."
  (let ((login (gr8run-login name)))
    (append (getf login :inject-hosts) (getf login :refresh-hosts) (getf login :allow))))

(defparameter +gr8run-host-pattern+ "^(\\*\\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")

(defun %gr8run-invalid (control &rest arguments)
  (apply #'core-resource-error 422 "Invalid" (concatenate 'string "Gr8Run " control) arguments))

(defun %gr8run-strings-p (value &optional (test (constantly t)))
  (and (vectorp value) (not (stringp value))
       (every (lambda (item) (and (stringp item) (funcall test item))) value)))

(defun %gr8run-host-p (host)
  (and (stringp host) (cl-ppcre:scan +gr8run-host-pattern+ host)))

(defun %gr8run-duration-p (text)
  "True for a Go duration gr8 accepts as a ttl: 30m, 1h30m, 90s."
  (and (stringp text) (cl-ppcre:scan "^([0-9]+(\\.[0-9]+)?(ns|us|ms|s|m|h))+$" text)))

(defun %gr8run-secret-ref (credential field where)
  "Check CREDENTIAL's FIELD names a Secret in the namespace, by name and an optional key."
  (let ((ref (gethash field credential)))
    (unless (and (hash-table-p ref) (dns-subdomain-p (gethash "name" ref))
                 (null (set-difference (loop for key being the hash-keys of ref collect key)
                                       '("name" "key") :test #'equal))
                 (multiple-value-bind (key present) (gethash "key" ref)
                   (or (not present) (and (stringp key) (plusp (length key))))))
      (%gr8run-invalid "~A.~A must name a Secret in the namespace: {name, key}" where field))))

(defparameter +gr8run-token-fields+ '("env" "prefix" "ttl" "header" "template" "paths" "methods" "readPaths")
  "What only a token takes: the stand-in the sandbox holds, and where it goes.")

(defparameter +gr8run-handshake-fields+ '("keySecretRef" "knownHostsSecretRef" "user" "ports")
  "What only a client certificate or SSH key takes.")

(defun %gr8run-fields-refused (kind)
  "The credential fields KIND (NIL for a token) may not have."
  (cond ((null kind) (append +gr8run-handshake-fields+ '("namespaces")))
        ((equal kind "signingKey") (append '("hosts") +gr8run-token-fields+ +gr8run-handshake-fields+))
        ((equal kind "clientCertificate")
         (append +gr8run-token-fields+ '("namespaces" "knownHostsSecretRef" "user" "ports")))
        ((equal kind "sshKey") (append +gr8run-token-fields+ '("namespaces" "keySecretRef")))))

(defun validate-gr8run-login (credential where)
  "A stored login: a login gr8s knows and the Secret holding it, nothing else, since
where its token goes and how it refreshes are the login's (multigr8-1uy.15)."
  (let ((login (gethash "login" credential)))
    (unless (and (stringp login) (gr8run-login login))
      (%gr8run-invalid "~A.login must be one of ~{~A~^, ~}" where (mapcar #'car +gr8run-logins+)))
    (maphash (lambda (key value)
               (declare (ignore value))
               (unless (member key '("login" "secretRef") :test #'equal)
                 (%gr8run-invalid "~A.~A is not for a login, whose hosts and refresh are its own" where key)))
             credential)
    (let ((ref (gethash "secretRef" credential)))
      (unless (and (hash-table-p ref) (dns-subdomain-p (gethash "name" ref))
                   (= 1 (hash-table-count ref)))
        (%gr8run-invalid "~A.secretRef must name the login's Secret in the namespace: {name}" where)))))

(defun validate-gr8run-credential (credential where)
  (unless (hash-table-p credential) (%gr8run-invalid "~A must be an object" where))
  (when (nth-value 1 (gethash "login" credential))
    (return-from validate-gr8run-credential (validate-gr8run-login credential where)))
  (maphash (lambda (key value)
             (declare (ignore value))
             (cond ((member key '("from" "keyFrom" "knownHostsFrom") :test #'equal)
                    (%gr8run-invalid "~A.~A reads the host; a Gr8Run names a Secret with secretRef instead"
                                     where key))
                   ((not (member key +gr8run-credential-fields+ :test #'equal))
                    (%gr8run-invalid "~A.~A is not supported" where key))))
           credential)
  (unless (gethash "secretRef" credential)
    (%gr8run-invalid "~A needs a secretRef: a Gr8Run holds no secret" where))
  (dolist (field '("secretRef" "keySecretRef" "knownHostsSecretRef"))
    (when (nth-value 1 (gethash field credential))
      (%gr8run-secret-ref credential field where)))
  (let ((kind (gethash "kind" credential)))
    (when (and kind (not (member kind +gr8run-credential-kinds+ :test #'equal)))
      (%gr8run-invalid "~A.kind must be one of ~{~A~^, ~}, or absent for a token"
                       where +gr8run-credential-kinds+))
    ;; Each kind takes only its own fields, as gr8's ParsePolicy has it
    ;; (multigr8-1uy.9): a token's stand-in shape means nothing on a handshake,
    ;; a handshake's on a token, and a signing key is for no host.
    (dolist (field (%gr8run-fields-refused kind))
      (when (nth-value 1 (gethash field credential))
        (%gr8run-invalid "~A.~A is not for ~:[a token~;a ~:*~A~]" where field kind)))
    ;; A signing key is for no host: the node's agent signs with it.
    (if (equal kind "signingKey")
        (multiple-value-bind (namespaces present) (gethash "namespaces" credential)
          (when (and present (not (%gr8run-strings-p namespaces (lambda (n) (plusp (length n))))))
            (%gr8run-invalid "~A.namespaces must list signature namespaces" where)))
        (unless (and (%gr8run-strings-p (gethash "hosts" credential) #'%gr8run-host-p)
                     (plusp (length (gethash "hosts" credential))))
          (%gr8run-invalid "~A.hosts must list hostnames, *.example.com for subdomains" where))))
  (flet ((check (field test message)
           (multiple-value-bind (value present) (gethash field credential)
             (when (and present (not (funcall test value)))
               (%gr8run-invalid "~A.~A ~A" where field message)))))
    (check "header" (lambda (v) (and (stringp v) (cl-ppcre:scan "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$" v)))
           "must be an HTTP header name")
    (check "template" (lambda (v) (and (stringp v) (cl-ppcre:scan "\\{\\{\\s*\\.Token\\s*\\}\\}" v)))
           "must hold {{ .Token }}")
    (check "env" (lambda (v) (and (stringp v) (cl-ppcre:scan "^[A-Za-z_][A-Za-z0-9_]*$" v)))
           "must be a variable name")
    (check "prefix" (lambda (v) (and (stringp v) (cl-ppcre:scan "^[A-Za-z0-9_]{0,16}$" v)))
           "must be up to 16 letters, digits or _")
    (check "ttl" #'%gr8run-duration-p "must be a duration such as 30m")
    (check "user" (lambda (v) (and (stringp v) (plusp (length v)))) "must name a user")
    (check "ports" (lambda (v) (and (vectorp v) (not (stringp v))
                                    (every (lambda (p) (and (integerp p) (<= 1 p 65535))) v)))
           "must list ports from 1 to 65535")
    (check "paths" (lambda (v) (%gr8run-strings-p v (lambda (p) (plusp (length p)))))
           "must list path prefixes, or =PATH for one path")
    (check "methods" (lambda (v) (%gr8run-strings-p v (lambda (m) (cl-ppcre:scan "^[A-Z]{1,16}$" m))))
           "must list HTTP methods in capitals")
    (check "readPaths" (lambda (v) (%gr8run-strings-p v (lambda (p) (plusp (length p)))))
           "must list path prefixes, or =PATH for one path")))

(defun validate-gr8run (object)
  "Validate Gr8Run OBJECT's spec; signal a 422 naming the first problem."
  (let ((spec (gethash "spec" object)))
    (unless (hash-table-p spec) (%gr8run-invalid "spec must be an object"))
    (dolist (key (loop for key being the hash-keys of spec collect key))
      (unless (member key '("pod" "command" "policy" "cluster") :test #'equal)
        (%gr8run-invalid "spec.~A is not supported" key)))
    (unless (dns-subdomain-p (gethash "pod" spec))
      (%gr8run-invalid "spec.pod must name a Pod in the namespace"))
    ;; A namespace and an account there to act as (multigr8-kdw.2); the namespace must
    ;; grant it, which the controller checks.
    (multiple-value-bind (cluster present) (gethash "cluster" spec)
      (when present
        (unless (and (hash-table-p cluster)
                     (null (set-difference (loop for key being the hash-keys of cluster collect key)
                                           '("namespace" "serviceAccount") :test #'equal))
                     (dns-subdomain-p (gethash "namespace" cluster))
                     (not (find #\. (gethash "namespace" cluster)))
                     (dns-subdomain-p (gethash "serviceAccount" cluster)))
          (%gr8run-invalid "spec.cluster must name a namespace and a ServiceAccount there: {namespace, serviceAccount}"))))
    (let ((command (gethash "command" spec)))
      (unless (and (stringp command) (plusp (length command)) (not (find #\/ command)))
        (%gr8run-invalid "spec.command must name the command by its base name")))
    (let ((policy (gethash "policy" spec (core-object))))
      (unless (hash-table-p policy) (%gr8run-invalid "spec.policy must be an object"))
      (dolist (key (loop for key being the hash-keys of policy collect key))
        (cond ((member key '("run" "desktop" "resources") :test #'equal)
               (%gr8run-invalid "spec.policy.~A is the host's, not a Gr8Run's" key))
              ((not (member key +gr8run-policy-fields+ :test #'equal))
               (%gr8run-invalid "spec.policy.~A is not supported" key))))
      (dolist (field '("hosts" "refuse"))
        (multiple-value-bind (hosts present) (gethash field policy)
          (when (and present (not (%gr8run-strings-p hosts #'%gr8run-host-p)))
            (%gr8run-invalid "spec.policy.~A must list hostnames, *.example.com for subdomains" field))
          ;; Its policy holds 25 peers of 25 names, with room for its logins' and the API's.
          (when (and present (> (length hosts) +gr8run-max-hosts+))
            (%gr8run-invalid "spec.policy.~A may list at most ~D hosts" field +gr8run-max-hosts+))))
      (multiple-value-bind (hide present) (gethash "hide" policy)
        (when (and present (not (%gr8run-strings-p hide #'%sbp-home-path-p)))
          (%gr8run-invalid "spec.policy.hide must list paths in the working directory, without ..")))
      (multiple-value-bind (credentials present) (gethash "credentials" policy)
        (when present
          (unless (and (vectorp credentials) (not (stringp credentials)))
            (%gr8run-invalid "spec.policy.credentials must be a list"))
          (loop for credential across credentials
                for i from 0
                do (validate-gr8run-credential credential (format nil "spec.policy.credentials[~D]" i)))))
      ;; home, env and egress become the run's SandboxProfile: checked as one is.
      (let ((profile (core-object "commands" (vector (gethash "command" spec)))))
        (dolist (field '("home" "env" "egress"))
          (multiple-value-bind (value present) (gethash field policy)
            (when present (setf (gethash field profile) value))))
        (handler-case (validate-sandbox-profile (core-object "spec" profile))
          (gr8s.model:kubernetes-error (e)
            (%gr8run-invalid "spec.policy: ~A"
                             (let ((message (gr8s.model:kubernetes-error-message e)))
                               (if (eql 0 (search "SandboxProfile spec." message))
                                   (subseq message (length "SandboxProfile spec."))
                                   message)))))))))
