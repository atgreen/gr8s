;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; gr8s as a Cluster API bootstrap provider: its resources.
;;;;
;;;; Cluster API's infrastructure providers create cloud machines; a bootstrap
;;;; provider gives each the data it boots with. gr8s's is built into `gr8s serve'
;;;; (docs/design-cloud-node-provisioning.md) and, with `serve --cluster-api-bootstrap',
;;;; registers what the v1beta2 contract requires (cluster-api
;;;; docs/book/src/developer/providers/contracts/bootstrap-config.md): namespaced
;;;; GR8sConfig and GR8sConfigTemplate CRDs in bootstrap.cluster.x-k8s.io, named as
;;;; contract.CalculateCRDName names them, labelled with the contract version each
;;;; CRD version serves, in the cluster-api category, with a status subresource;
;;;; and a ClusterRole aggregated into Cluster API's manager role, which creates
;;;; GR8sConfigs from templates. The controller that fills in a GR8sConfig's data
;;;; Secret and status is work item C11. Work item C9.

(in-package #:gr8s.controllers)

(defparameter +cluster-api-bootstrap-group+ "bootstrap.cluster.x-k8s.io")
(defparameter +cluster-api-bootstrap-version+ "v1alpha1"
  "The one version gr8s serves its bootstrap resources at.")
(defparameter +cluster-api-contract-label+ "cluster.x-k8s.io/v1beta2"
  "Maps the Cluster API contract version gr8s implements to the CRD versions that
   serve it (underscore-separated).")

(defun cluster-api-bootstrap-crd (kind)
  "The CustomResourceDefinition of KIND (GR8sConfig or GR8sConfigTemplate)."
  (let* ((plural (format nil "~(~A~)s" kind))
         (status (core-object "type" "object" "x-kubernetes-preserve-unknown-fields" t)))
    (core-object
     "apiVersion" "apiextensions.k8s.io/v1" "kind" "CustomResourceDefinition"
     "metadata" (core-object
                 "name" (format nil "~A.~A" plural +cluster-api-bootstrap-group+)
                 "labels" (core-object +cluster-api-contract-label+ +cluster-api-bootstrap-version+
                                       "app.kubernetes.io/managed-by" "gr8s"))
     "spec" (core-object
             "group" +cluster-api-bootstrap-group+ "scope" "Namespaced"
             "names" (core-object "kind" kind "listKind" (format nil "~AList" kind)
                                  "plural" plural "singular" (format nil "~(~A~)" kind)
                                  "categories" (vector "cluster-api"))
             "versions"
             (vector
              (core-object
               "name" +cluster-api-bootstrap-version+ "served" t "storage" t
               "subresources" (core-object "status" (core-object))
               "schema" (core-object
                         "openAPIV3Schema"
                         (core-object
                          "type" "object"
                          "properties" (core-object
                                        "spec" (core-object "type" "object"
                                                            "x-kubernetes-preserve-unknown-fields" t)
                                        "status" status)))))))))

(defun cluster-api-bootstrap-cluster-role ()
  "Read/write on gr8s's bootstrap resources for Cluster API's manager, through the
   aggregation label its ClusterRole selects, as the contract asks of a provider."
  (core-object
   "metadata" (core-object "name" "gr8s:cluster-api-bootstrap"
                           "labels" (core-object "cluster.x-k8s.io/aggregate-to-manager" "true"
                                                 "app.kubernetes.io/managed-by" "gr8s"))
   "rules" (vector
            (core-object "apiGroups" (vector +cluster-api-bootstrap-group+)
                         "resources" (vector "gr8sconfigs" "gr8sconfigs/status"
                                             "gr8sconfigtemplates")
                         "verbs" (vector "create" "delete" "get" "list" "patch" "update" "watch")))))

(defun ensure-cluster-api-bootstrap-resources (store)
  "Create gr8s's bootstrap CRDs and Cluster API's ClusterRole for them, keeping any
   that exist. Idempotent; a concurrent creator's object wins."
  (flet ((ensure (resource object)
           (handler-case (gr8s.resources::create-core-resource store resource object nil)
             (kubernetes-error (condition)
               (unless (= 409 (kubernetes-error-status-code condition))
                 (error condition))))))
    (ensure "customresourcedefinitions" (cluster-api-bootstrap-crd "GR8sConfig"))
    (ensure "customresourcedefinitions" (cluster-api-bootstrap-crd "GR8sConfigTemplate"))
    (ensure "clusterroles" (cluster-api-bootstrap-cluster-role))))

;;; Bootstrap data (C10)
;;;
;;; A GR8sConfig's spec names the gr8s release a machine installs: its version and,
;;; per architecture, the SHA-256 of the release tarball (which holds install.sh,
;;; its lifecycle scripts and the binary). The data downloads that one tarball,
;;; checks it, and runs the install.sh inside on the binary beside it, so nothing
;;; unchecked runs. The join token is written to a 0600 file install.sh moves into
;;; the agent's environment file (INSTALL_GR8S_TOKEN_FILE) and deletes; it appears
;;; nowhere else. The data is cloud-config written as JSON, which YAML parsers
;;; read, so no value needs YAML quoting; every value reaching the shell is checked
;;; against a narrow character set first and single-quoted as well.

(defparameter +gr8s-release-base+ "https://github.com/atgreen/gr8s/releases/download")
(defparameter +bootstrap-token-path+ "/run/gr8s/join-token")
(defparameter +bootstrap-sentinel-path+ "/run/cluster-api/bootstrap-success.complete"
  "The file Cluster API's contract has bootstrap data create on success.")
(defparameter +default-registration-taints+ '("node.cluster.x-k8s.io/uninitialized:NoSchedule")
  "Taints a machine's Node registers with unless its GR8sConfig says otherwise: the
   one Cluster API removes once it has synced the Machine to the Node.")

(defun bootstrap-spec-error (control &rest arguments)
  (error 'kubernetes-error :status-code 422 :reason "Invalid"
                           :message (apply #'format nil control arguments)))

(defun shell-safe-word-p (value &optional (extra ""))
  "VALUE is a non-empty string of letters, digits and -._/:=@+, or EXTRA."
  (and (stringp value) (plusp (length value)) (<= (length value) 1024)
       (every (lambda (c) (or (alphanumericp c) (find c "-._/:=@+,") (find c extra)))
              value)
       (every (lambda (c) (< (char-code c) 128)) value)))

(defun bootstrap-release (spec)
  "SPEC's release as (values version sha256-by-architecture release-base), checked."
  (let ((version (gethash "version" spec))
        (sha256 (gethash "sha256" spec))
        (base (gethash "releaseBase" spec +gr8s-release-base+)))
    (unless (and (shell-safe-word-p version)
                 (let ((bare (string-left-trim "v" version)))
                   (and (plusp (length bare)) (digit-char-p (char bare 0)))))
      (bootstrap-spec-error "spec.version must be a gr8s release version, such as v1.37.2-gr8s.1"))
    (unless (and (hash-table-p sha256) (plusp (hash-table-count sha256)))
      (bootstrap-spec-error "spec.sha256 must map architectures to their release tarball's SHA-256"))
    (maphash (lambda (architecture digest)
               (unless (member architecture '("amd64" "arm64") :test #'equal)
                 (bootstrap-spec-error "spec.sha256 has an unknown architecture ~S" architecture))
               (unless (and (stringp digest) (= 64 (length digest))
                            (every (lambda (c) (digit-char-p c 16)) digest))
                 (bootstrap-spec-error "spec.sha256.~A must be 64 hexadecimal digits" architecture)))
             sha256)
    (unless (and (shell-safe-word-p base) (uiop:string-prefix-p "https://" base))
      (bootstrap-spec-error "spec.releaseBase must be an https URL"))
    (values version sha256 (string-right-trim "/" base))))

(defun bootstrap-agent-arguments (spec node-name servers ca-pin)
  "The agent command line install.sh runs, checked word by word."
  (let ((taints (let ((value (gethash "registerWithTaints" spec 'absent)))
                  (cond ((eq value 'absent) +default-registration-taints+)
                        ((member value '(nil null)) nil)
                        (t (coerce value 'list)))))
        (cloud-provider (gethash "cloudProvider" spec))
        (extra (coerce (gethash "agentArgs" spec #()) 'list)))
    (when taints
      (handler-case (gr8s.resources::parse-registration-taints taints)
        (kubernetes-error (condition)
          (bootstrap-spec-error "spec.registerWithTaints: ~A" (gr8s.model::kubernetes-error-message condition)))))
    (unless (member cloud-provider '(nil null "" "external") :test #'equal)
      (bootstrap-spec-error "spec.cloudProvider must be external or empty"))
    (dolist (word extra)
      (unless (and (shell-safe-word-p word) (not (member word '("--token" "--token-file") :test #'equal)))
        (bootstrap-spec-error "spec.agentArgs entry ~S is not allowed" word)))
    (dolist (server servers)
      (unless (shell-safe-word-p server)
        (error "control-plane endpoint ~S can't be put in bootstrap data" server)))
    (unless (and (stringp ca-pin) (= 64 (length ca-pin)) (every (lambda (c) (digit-char-p c 16)) ca-pin))
      (error "the CA pin must be a SHA-256 fingerprint"))
    (append (list "agent" "--server" (format nil "~{~A~^,~}" servers)
                  "--node-name" node-name "--ca-pin" ca-pin
                  "--state-directory" "/var/lib/gr8s/agent" "--provider-id" "auto")
            (when (equal cloud-provider "external") (list "--cloud-provider" "external"))
            (when taints (list "--register-with-taints" (format nil "~{~A~^,~}" taints)))
            extra)))

(defun shell-quote (word)
  "WORD single-quoted for sh. Callers only pass checked words, which hold no quote."
  (format nil "'~A'" word))

(defun render-bootstrap-data (spec &key node-name token ca-pin servers)
  "The cloud-config a machine boots with to join as NODE-NAME: install SPEC's gr8s
   release, then run the agent against SERVERS (host:port strings) with TOKEN and the
   cluster CA pinned to CA-PIN, and on success create Cluster API's sentinel file.
   Signals a 422 KUBERNETES-ERROR for an invalid SPEC."
  (unless (and (stringp node-name) (dns-subdomain-p node-name))
    (bootstrap-spec-error "the node name ~S is not a DNS subdomain" node-name))
  (gr8s.security::split-join-token token)
  (unless servers (error "bootstrap data needs at least one control-plane endpoint"))
  (multiple-value-bind (version sha256 base) (bootstrap-release spec)
    (let* ((arguments (bootstrap-agent-arguments spec node-name servers ca-pin))
           (cases (with-output-to-string (out)
                    (maphash (lambda (architecture digest)
                               (format out "  ~A) want=~A ;;~%"
                                       (if (equal architecture "amd64") "x86_64|amd64" "aarch64|arm64")
                                       (shell-quote (format nil "~A:~A" architecture digest))))
                             sha256)))
           (script
             (format nil "set -eu
umask 077
case \"$(uname -m)\" in
~A  *) echo \"gr8s bootstrap: no release for $(uname -m)\" >&2; exit 1 ;;
esac
architecture=${want%%:*}
digest=${want#*:}
version=~A
work=/run/gr8s/install
rm -rf \"$work\"; mkdir -p \"$work\"
tarball=\"$work/gr8s-${version#v}-linux-$architecture.tar.gz\"
curl --fail --location --retry 5 --output \"$tarball\" ~A/\"$version\"/\"gr8s-${version#v}-linux-$architecture.tar.gz\"
echo \"$digest  $tarball\" | sha256sum -c -
tar -xzf \"$tarball\" -C \"$work\"
bundle=\"$work/gr8s-${version#v}-linux-$architecture\"
INSTALL_GR8S_MODE=agent INSTALL_GR8S_BINARY=\"$bundle/gr8s\" INSTALL_GR8S_TOKEN_FILE=~A \\
  INSTALL_GR8S_EXEC_ARGS=~A sh \"$bundle/install.sh\"
mkdir -p ~A
touch ~A
"
                     cases (shell-quote version) (shell-quote base)
                     (shell-quote +bootstrap-token-path+)
                     (shell-quote (format nil "~{~A~^ ~}" arguments))
                     (shell-quote (directory-namestring +bootstrap-sentinel-path+))
                     (shell-quote +bootstrap-sentinel-path+))))
      (concatenate
       'string "#cloud-config" (string #\Newline)
       (com.inuoe.jzon:stringify
        (core-object
         "write_files" (vector (core-object "path" +bootstrap-token-path+ "permissions" "0600"
                                            "owner" "root:root" "content" token))
         "runcmd" (vector (vector "sh" "-c" script))))
       (string #\Newline)))))

;;; The bootstrap controller (C11a)
;;;
;;; On the leader, every pass: for each GR8sConfig a Cluster API Machine owns that
;;; has no data Secret yet, issue a join token for the Machine's name (the name its
;;; Node will have), render the data, and write the Secret the contract asks for --
;;; named after the GR8sConfig, labelled with its cluster, owned by it, type
;;; cluster.x-k8s.io/secret, with the data under `value' and its `format' -- then
;;; report it in status. The token is in that Secret and nowhere else: not in
;;; status, conditions, events or logs. A spec or endpoint problem is a condition,
;;; found before any token is issued. Token refresh and revocation are C11b.

(defparameter +gr8s-config-resource+ "custom:bootstrap.cluster.x-k8s.io/gr8sconfigs")
(defparameter +bootstrap-token-ttl+ (* 2 60 60)
  "How long a machine's join token works: long enough for an instance to be
   created and boot, short enough that one never used soon stops working.")
(defparameter +bootstrap-token-annotation+ "bootstrap.gr8s.io/join-token-id"
  "On the data Secret: the public identifier of the token in it, to revoke it by.")

(defparameter +bootstrap-token-finalizer+ "bootstrap.gr8s.io/join-token"
  "Keeps a GR8sConfig whose data Secret holds a join token until the token is revoked.")

;;; Token lifecycle (C11b). A machine's data is read once, at its first boot, so a
;;; token is never replaced: like CAPI's kubeadm provider, the controller extends
;;; it while the Machine's Node hasn't registered, and revokes it when the
;;; GR8sConfig goes. In HA a token is a replicated record (C2b); on a single server,
;;; a file. A token is spent when its Node enrolls, after which neither matters.

(defun bootstrap-token-expiry (store pki identifier)
  "When the token IDENTIFIER stops working, if it is still unused; else NIL."
  (let ((record (or (and (pod-store-consensus-commit-fn store)
                         (gr8s.resources::replicated-join-token store identifier))
                    (ignore-errors (gr8s.security::load-token-record pki identifier)))))
    (and record (equal "unused" (gethash "state" record))
         (integerp (gethash "expiresAt" record))
         (gethash "expiresAt" record))))

(defun bootstrap-token-extend (store pki identifier expires-at)
  (if (and (pod-store-consensus-commit-fn store)
           (gr8s.resources::replicated-join-token store identifier))
      (gr8s.resources::extend-replicated-join-token store identifier expires-at)
      (gr8s.security::extend-join-token pki identifier expires-at)))

(defun bootstrap-token-revoke (store pki identifier)
  "Revoke the token IDENTIFIER wherever it is recorded: replicated, and this
   member's file if it has one. Revoking a spent or unknown token does nothing."
  (when (and (pod-store-consensus-commit-fn store)
             (gr8s.resources::replicated-join-token store identifier))
    (gr8s.resources::revoke-replicated-join-token store identifier))
  (handler-case (gr8s.security::revoke-join-token pki identifier)
    (gr8s.security::pki-error () nil)))

(defun bootstrap-secret-token-identifier (store namespace name)
  (let ((secret (ignore-errors (get-core-resource store "secrets" namespace name))))
    (and secret
         (let ((annotations (gethash "annotations" (gethash "metadata" secret))))
           (and (hash-table-p annotations) (gethash +bootstrap-token-annotation+ annotations))))))

(defun gr8s-config-finalizers (store namespace name transform)
  "Replace the GR8sConfig's finalizers with TRANSFORM applied to them (a list)."
  (update-core-resource store +gr8s-config-resource+ namespace name
    (lambda (config)
      (let ((metadata (gethash "metadata" config)))
        (setf (gethash "finalizers" metadata)
              (coerce (funcall transform (coerce (gethash "finalizers" metadata #()) 'list)) 'vector)))
      config)))

(defun finish-deleted-gr8s-config (store pki config)
  "Revoke the unused token of a deleted GR8sConfig, then let it go."
  (let* ((metadata (gethash "metadata" config))
         (namespace (gethash "namespace" metadata))
         (name (gethash "name" metadata)))
    (when (find +bootstrap-token-finalizer+ (gethash "finalizers" metadata #()) :test #'equal)
      (let ((identifier (bootstrap-secret-token-identifier store namespace name)))
        (when identifier (bootstrap-token-revoke store pki identifier)))
      (gr8s-config-finalizers store namespace name
                              (lambda (finalizers) (remove +bootstrap-token-finalizer+ finalizers :test #'equal))))))

(defun keep-bootstrap-token-alive (store pki config machine)
  "While MACHINE's Node hasn't registered, extend its token once less than half its
   lifetime is left. Returns T when it was extended."
  (let* ((metadata (gethash "metadata" config))
         (identifier (bootstrap-secret-token-identifier store (gethash "namespace" metadata)
                                                        (gethash "name" metadata)))
         (expires-at (and identifier (bootstrap-token-expiry store pki identifier)))
         (now (get-universal-time)))
    (when (and expires-at
               (not (gethash machine (gr8s.store::pod-store-nodes store)))
               (< (- expires-at now) (floor +bootstrap-token-ttl+ 2)))
      (bootstrap-token-extend store pki identifier (+ now +bootstrap-token-ttl+)))))

(defun gr8s-config-machine-name (config)
  "The name of the Cluster API Machine that owns CONFIG, or NIL."
  (let ((owner (find-if (lambda (reference)
                          (and (equal "Machine" (gethash "kind" reference))
                               (uiop:string-prefix-p "cluster.x-k8s.io/" (gethash "apiVersion" reference ""))))
                        (gethash "ownerReferences" (gethash "metadata" config) #()))))
    (and owner (gethash "name" owner))))

(defun gr8s-config-paused-p (config)
  (let ((annotations (gethash "annotations" (gethash "metadata" config))))
    (and (hash-table-p annotations) (nth-value 1 (gethash "cluster.x-k8s.io/paused" annotations)))))

(defun gr8s-config-status-patch (store namespace name status)
  "Merge STATUS's fields into the GR8sConfig's status, through its status
   subresource (an ordinary update keeps the stored status, as upstream's does)."
  (let ((gr8s.resources::*crd-status-write* t))
    (update-core-resource store +gr8s-config-resource+ namespace name
      (lambda (config)
        (let ((current (gethash "status" config)))
          (unless (hash-table-p current)
            (setf current (core-object) (gethash "status" config) current))
          (maphash (lambda (key value) (setf (gethash key current) value)) status))
        config))))

(defun gr8s-config-condition (status reason message)
  "The DataSecretAvailable condition, as Cluster API's v1beta2 conditions are written."
  (core-object "conditions"
               (vector (core-object "type" "DataSecretAvailable" "status" status "reason" reason
                                    "message" message
                                    "lastTransitionTime" (cm-rfc3339 (get-universal-time))))))

(defun bootstrap-secret (config data token-identifier)
  "The data Secret for CONFIG holding DATA, as the bootstrap contract asks."
  (let* ((metadata (gethash "metadata" config))
         (labels (gethash "labels" metadata))
         (cluster (and (hash-table-p labels) (gethash "cluster.x-k8s.io/cluster-name" labels))))
    (core-object
     "apiVersion" "v1" "kind" "Secret"
     "metadata" (core-object
                 "name" (gethash "name" metadata) "namespace" (gethash "namespace" metadata)
                 "labels" (if cluster (core-object "cluster.x-k8s.io/cluster-name" cluster) (core-object))
                 "annotations" (core-object +bootstrap-token-annotation+ token-identifier)
                 "ownerReferences" (vector (core-object
                                            "apiVersion" (format nil "~A/~A" +cluster-api-bootstrap-group+
                                                                 +cluster-api-bootstrap-version+)
                                            "kind" "GR8sConfig" "name" (gethash "name" metadata)
                                            "uid" (gethash "uid" metadata) "controller" t)))
     "type" "cluster.x-k8s.io/secret"
     "data" (core-object
             "value" (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes data))
             "format" (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes "cloud-config"))))))

(defun reconcile-gr8s-config (store pki endpoints config)
  "Give CONFIG its data Secret if it is a Machine's, unpaused, and has none yet."
  (let* ((metadata (gethash "metadata" config))
         (namespace (gethash "namespace" metadata))
         (name (gethash "name" metadata))
         (machine (gr8s-config-machine-name config))
         (status (gethash "status" config))
         (written (and (hash-table-p status) (gethash "dataSecretName" status))))
    (when (gethash "deletionTimestamp" metadata)
      (finish-deleted-gr8s-config store pki config)
      (return-from reconcile-gr8s-config nil))
    (when (or (gr8s-config-paused-p config) (null machine))
      (return-from reconcile-gr8s-config nil))
    (when (and written (ignore-errors (get-core-resource store "secrets" namespace written)))
      (keep-bootstrap-token-alive store pki config machine)
      (return-from reconcile-gr8s-config nil))
    (unless endpoints
      (gr8s-config-status-patch
       store namespace name
       (gr8s-config-condition "False" "NoControlPlaneEndpoint"
                              "gr8s knows no control-plane endpoint machines can reach; set serve --cluster-api-endpoint or --node-address"))
      (return-from reconcile-gr8s-config nil))
    ;; Check the spec with a placeholder token, so a bad spec costs no real one.
    (handler-case
        (render-bootstrap-data (gethash "spec" config (core-object))
                               :node-name machine :servers endpoints
                               :ca-pin (gr8s.security::cluster-pki-ca-fingerprint pki)
                               :token (format nil "~A.~A" (make-string 24 :initial-element #\0)
                                              (make-string 64 :initial-element #\0)))
      (kubernetes-error (condition)
        (gr8s-config-status-patch store namespace name
                                  (gr8s-config-condition "False" "InvalidSpec"
                                                         (gr8s.model::kubernetes-error-message condition)))
        (return-from reconcile-gr8s-config nil)))
    ;; The finalizer first: from the moment a token exists, deleting the
    ;; GR8sConfig revokes it.
    (gr8s-config-finalizers store namespace name
                            (lambda (finalizers) (adjoin +bootstrap-token-finalizer+ finalizers :test #'equal)))
    (let* ((token (gr8s.security::create-join-token pki machine :ttl +bootstrap-token-ttl+))
           (data (render-bootstrap-data (gethash "spec" config (core-object))
                                        :node-name machine :token token :servers endpoints
                                        :ca-pin (gr8s.security::cluster-pki-ca-fingerprint pki)))
           (secret (bootstrap-secret config data (gr8s.security::join-token-identifier token))))
      (handler-case (create-core-resource store "secrets" secret namespace)
        (kubernetes-error (condition)
          (unless (= 409 (kubernetes-error-status-code condition)) (error condition))
          (let ((existing (get-core-resource store "secrets" namespace name)))
            (unless (find (gethash "uid" metadata)
                          (gethash "ownerReferences" (gethash "metadata" existing) #())
                          :key (lambda (reference) (gethash "uid" reference)) :test #'equal)
              ;; Someone else's Secret: never overwrite it, and spend no token on it.
              (gr8s.security::revoke-join-token pki (gr8s.security::join-token-identifier token))
              (gr8s-config-status-patch
               store namespace name
               (gr8s-config-condition "False" "SecretConflict"
                                      (format nil "Secret ~A/~A exists and this GR8sConfig doesn't own it"
                                              namespace name)))
              (return-from reconcile-gr8s-config nil))
            ;; This GR8sConfig's own Secret, which status lost: replace its data.
            (update-core-resource store "secrets" namespace name
              (lambda (mine)
                (setf (gethash "data" mine) (gethash "data" secret)
                      (gethash "type" mine) (gethash "type" secret)
                      (gethash "annotations" (gethash "metadata" mine))
                      (gethash "annotations" (gethash "metadata" secret)))
                mine)))))
      ;; In HA, publish the token now the Secret holds it, so whichever member
      ;; the machine reaches knows it (the monitor would within a second anyway).
      (when (pod-store-consensus-commit-fn store)
        (gr8s.resources::publish-local-join-tokens store pki))
      (let ((done (gr8s-config-condition "True" "Ready" "The bootstrap data Secret has been created")))
        (setf (gethash "dataSecretName" done) name
              (gethash "initialization" done) (core-object "dataSecretCreated" t)
              ;; The deprecated v1beta1 contract's signal, kept until Cluster API drops it.
              (gethash "ready" done) t)
        (gr8s-config-status-patch store namespace name done))
      t)))

(defun reconcile-gr8s-configs (store pki endpoints-function)
  "Control-plane pass: give every GR8sConfig a Machine owns its data Secret.
   ENDPOINTS-FUNCTION returns the host:port endpoints machines are told to reach.
   Does nothing until the GR8sConfig CRD exists. Fail-soft per GR8sConfig."
  (let* ((types (gr8s.resources::crd-resource-types store))
         (*stored-resource-types* (append *stored-resource-types* types)))
    (when (find +gr8s-config-resource+ types :key #'first :test #'equal)
      (let ((endpoints (funcall endpoints-function)))
        (dolist (config (list-core-resources store +gr8s-config-resource+))
          (let ((metadata (gethash "metadata" config)))
            (handler-case (reconcile-gr8s-config store pki endpoints config)
              (error (condition)
                (format *error-output* "~&gr8s: GR8sConfig ~A/~A: ~A~%"
                        (gethash "namespace" metadata) (gethash "name" metadata) condition)))))))))
