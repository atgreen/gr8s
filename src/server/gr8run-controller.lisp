;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Build what fences a gr8 run from its Gr8Run (multigr8-1uy.2, multigr8-1uy.3),
;;;; as gr8's client builds it today (internal/client allow.go and runpolicy.go): a
;;;; ClusterNetworkPolicy letting the run's Pod reach its policy's hosts, a
;;;; SandboxProfile carrying its egress block, and for its credentials a Secret each
;;;; and the SecurityProfile injecting them. The cluster-scoped two can't be owned by
;;;; the namespaced Gr8Run: each is named and annotated for it, and goes when it does;
;;;; the Secrets and SecurityProfile are owned by it as well. A credential's value is
;;;; copied from the Secret the Gr8Run names, never through the Gr8Run, and the
;;;; stand-in the sandbox holds instead is minted once, kept on gr8s's Secret, and
;;;; published in the Gr8Run's status for whoever makes the Pod. They are for the Pod the Gr8Run names in its own namespace alone,
;;;; so a Gr8Run widens nothing its namespace's other Pods may do. What the policy
;;;; asks of the sandbox itself (home, env, hide, refuse) is gr8's to apply inside
;;;; the Pod, reading the Gr8Run.

(in-package #:gr8s.server)

(defparameter +gr8run-annotation+ "gr8s.io/gr8run"
  "On what gr8s builds for a Gr8Run: NAMESPACE/NAME of the Gr8Run it is for.")

(defun gr8run-object-name (namespace name)
  "The name of what gr8s builds for Gr8Run NAME in NAMESPACE: unique across
namespaces, and never one gr8's client or a run namespace uses."
  (format nil "gr8run.~A.~A" namespace name))

(defun gr8run-built-metadata (namespace name pod)
  (core-object "name" (gr8run-object-name namespace name)
               "labels" (core-object "app.kubernetes.io/managed-by" "gr8" +gr8-run-label+ pod)
               "annotations" (core-object +gr8run-annotation+ (format nil "~A/~A" namespace name))))

(defun gr8run-reachable-hosts (policy)
  "The hosts POLICY's run may reach: its own, and its logins' (multigr8-1uy.15), which a
gr8 run reaches without listing them."
  (let ((hosts (coerce (gethash "hosts" policy #()) 'list)))
    (loop for credential across (gethash "credentials" policy #())
          for login = (and (hash-table-p credential) (gethash "login" credential))
          when login
            do (dolist (host (gr8s.resources::gr8run-login-hosts login))
                 (pushnew host hosts :test #'equal)))
    (coerce hosts 'vector)))

(defun gr8run-objects (gr8run &key cluster-namespace)
  "What GR8RUN's policy asks gr8s to build, as (resource object) pairs. With
CLUSTER-NAMESPACE, one granting it (GR8RUN-CLUSTER-GRANT), its Pod may also reach the
API's name and that namespace's Pods, as a gr8 run reaches its own (multigr8-kdw.2)."
  (let* ((metadata (gethash "metadata" gr8run))
         (namespace (gethash "namespace" metadata))
         (name (gethash "name" metadata))
         (spec (gethash "spec" gr8run))
         (pod (gethash "pod" spec))
         (policy (gethash "policy" spec (core-object)))
         (hosts (let ((hosts (gr8run-reachable-hosts policy)))
                  (if cluster-namespace (concatenate 'vector hosts (vector gr8s.network::+gr8-run-api-host+)) hosts)))
         (egress (gethash "egress" policy))
         (in-namespace (core-object "matchLabels" (core-object "kubernetes.io/metadata.name" namespace)))
         (objects '()))
    (when (plusp (length hosts))
      (push (list "clusternetworkpolicies"
                  (core-object
                   "apiVersion" "policy.networking.k8s.io/v1alpha2" "kind" "ClusterNetworkPolicy"
                   "metadata" (gr8run-built-metadata namespace name pod)
                   "spec" (core-object
                           "tier" "Admin" "priority" 10
                           "subject" (core-object "pods" (core-object
                                                          "namespaceSelector" in-namespace
                                                          "podSelector" (core-object "matchLabels"
                                                                                     (core-object +gr8-run-label+ pod))))
                           "egress" (concatenate
                                     'vector
                                     (vector (core-object "name" "gr8-allow" "action" "Accept"
                                                          "to" (gr8s.network::domain-name-peers hosts)))
                                     (when cluster-namespace
                                       (vector (core-object "name" "gr8-run-namespace" "action" "Accept"
                                                            "to" (vector (core-object "namespaces"
                                                                                      (core-object "matchLabels"
                                                                                                   (core-object "kubernetes.io/metadata.name"
                                                                                                                cluster-namespace)))))))))))
            objects))
    (when egress
      (push (list "sandboxprofiles"
                  (core-object
                   "apiVersion" "gr8.gr8s.io/v1alpha1" "kind" "SandboxProfile"
                   "metadata" (gr8run-built-metadata namespace name pod)
                   "spec" (core-object "commands" (vector (gethash "command" spec)) "run" pod
                                       "egress" (gr8s.resources::copy-core-object egress)
                                       "namespaceSelector" (gr8s.resources::copy-core-object in-namespace))))
            objects))
    (nreverse objects)))

(defun gr8run-owner (gr8run)
  (let ((metadata (gethash "metadata" gr8run)))
    (vector (core-object "apiVersion" "gr8.gr8s.io/v1alpha1" "kind" "Gr8Run"
                         "name" (gethash "name" metadata) "uid" (gethash "uid" metadata)))))

(defun gr8run-credential-secret-name (name i) (format nil "gr8run-~A-credential-~D" name i))

(defun gr8run-new-stand-in (prefix)
  "PREFIX, gr8_, and 32 random hex digits: a stand-in as gr8's NewStandIn makes one."
  (format nil "~Agr8_~A" (or prefix "") (ironclad:byte-array-to-hex-string (ironclad:random-data 16))))

(defun gr8run-secret-data (store namespace credential)
  "The data, as base64 strings by key, and the type of the Secret holding CREDENTIAL,
copied from the Secrets it names in NAMESPACE, in the shape gr8's credentialSecret
gives each kind. Signals a string error saying what is missing."
  (flet ((value (ref default-key)
           (let* ((name (gethash "name" ref))
                  (key (gethash "key" ref default-key))
                  (secret (or (ignore-errors (gr8s.resources::get-core-resource store "secrets" namespace name))
                              (error "Secret ~A is not in namespace ~A" name namespace)))
                  (data (gethash "data" secret (core-object))))
             (or (gethash key data) (error "Secret ~A has no ~A" name key)))))
    (let ((kind (gethash "kind" credential))
          (ref (gethash "secretRef" credential)))
      (cond ((equal kind "clientCertificate")
             (values (core-object "tls.crt" (value ref "tls.crt")
                                  "tls.key" (value (gethash "keySecretRef" credential (core-object "name" (gethash "name" ref)))
                                                   "tls.key"))
                     "kubernetes.io/tls"))
            ((equal kind "sshKey")
             (let ((data (core-object "ssh-privatekey" (value ref "ssh-privatekey")))
                   (known (gethash "knownHostsSecretRef" credential)))
               (when known (setf (gethash "known_hosts" data) (value known "known_hosts")))
               (values data "kubernetes.io/ssh-auth")))
            ((equal kind "signingKey")
             (values (core-object "ssh-privatekey" (value ref "ssh-privatekey")) "kubernetes.io/ssh-auth"))
            (t (values (core-object "token" (value ref "token")) "Opaque"))))))

(defun gr8run-security-rule (credential i secret-name)
  "The SecurityProfile rule gr8's RunSecurityProfile gives the I-th CREDENTIAL."
  (let* ((kind (gethash "kind" credential))
         (rule-name (format nil "credential-~D" i))
         (match (core-object "domains" (gr8s.resources::copy-core-object (gethash "hosts" credential #()))
                             "schemes" (vector "https")))
         (ref (core-object "secret" (core-object "name" secret-name))))
    (flet ((rule (transformation &key (match match) more-matches)
             (let ((rule (core-object "name" rule-name)))
               (when match (setf (gethash "match" rule) (coerce (cons match more-matches) 'vector)))
               (setf (gethash "actions" rule) (core-object "tokenTransformation" transformation))
               rule)))
      (cond ((equal kind "signingKey")
             (let ((signing (core-object)))
               (when (gethash "namespaces" credential)
                 (setf (gethash "namespaces" signing) (gr8s.resources::copy-core-object (gethash "namespaces" credential))))
               (rule (core-object "type" "SigningKey" "failStrategy" "Block" "credentialRef" ref "signingKey" signing)
                     :match nil)))
            ((equal kind "sshKey")
             ;; The bastion logs in to the host's SSH, so no scheme narrows it.
             (remhash "schemes" match)
             (let ((ssh (core-object)))
               (when (gethash "user" credential) (setf (gethash "user" ssh) (gethash "user" credential)))
               (when (gethash "ports" credential)
                 (setf (gethash "ports" ssh) (gr8s.resources::copy-core-object (gethash "ports" credential))))
               (rule (core-object "type" "SSHKey" "failStrategy" "Block" "credentialRef" ref "sshKey" ssh))))
            ((equal kind "clientCertificate")
             (rule (core-object "type" "ClientCertificate" "failStrategy" "Block" "credentialRef" ref)))
            (t
             (flet ((paths (paths)
                      (map 'vector (lambda (path)
                                     (if (and (plusp (length path)) (char= #\= (char path 0)))
                                         (core-object "type" "Exact" "value" (subseq path 1))
                                         (core-object "type" "Prefix" "value" path)))
                           paths)))
               (when (gethash "paths" credential)
                 (setf (gethash "paths" match) (paths (gethash "paths" credential))))
               (when (gethash "methods" credential)
                 (setf (gethash "methods" match) (gr8s.resources::copy-core-object (gethash "methods" credential))))
               (setf (gethash "secret" ref) (core-object "name" secret-name "key" "token"))
               (rule (core-object "type" "ApiKey" "failStrategy" "Block" "credentialRef" ref
                                  "apiKey" (core-object
                                            "targetHeaders" (core-object "names" (vector (gethash "header" credential "authorization")))
                                            "value" (core-object "template" (gethash "template" credential "Bearer {{ .Token }}"))))
                     ;; readPaths: where the token goes only to read, GET and HEAD, as
                     ;; a second match of the same rule, so the one stand-in carries it.
                     :more-matches (when (plusp (length (gethash "readPaths" credential #())))
                                     (list (core-object "domains" (gr8s.resources::copy-core-object (gethash "hosts" credential #()))
                                                        "schemes" (vector "https")
                                                        "methods" (vector "GET" "HEAD")
                                                        "paths" (paths (gethash "readPaths" credential))))))))))))

(defun gr8run-login-rules (login i secret-name)
  "The SecurityProfile rules gr8's LoginRules gives login LOGIN, the I-th credential,
held in SECRET-NAME: its refresh at its token endpoint first, since rules match in
order and the inject rule would otherwise take the token request, then its access
token on its hosts. Both name the login's own Secret, so a refresh rotates the one
login every run shares (multigr8-1uy.15)."
  (let ((definition (gr8s.resources::gr8run-login login))
        (rules '()))
    (when (getf definition :refresh-hosts)
      (push (core-object
             "name" (format nil "credential-~D-refresh" i)
             "match" (vector (core-object "domains" (coerce (getf definition :refresh-hosts) 'vector)
                                          "schemes" (vector "https") "methods" (vector "POST")
                                          "paths" (vector (core-object "type" "Prefix"
                                                                       "value" (getf definition :refresh-path)))))
             "actions" (core-object "tokenTransformation"
                                    (core-object "type" "OAuthRefresh" "failStrategy" "Block"
                                                 "credentialRef" (core-object "secret" (core-object "name" secret-name)))))
            rules))
    (push (core-object
           "name" (format nil "credential-~D" i)
           "match" (vector (core-object "domains" (coerce (getf definition :inject-hosts) 'vector)
                                        "schemes" (vector "https")))
           "actions" (core-object "tokenTransformation"
                                  (core-object "type" "ApiKey" "failStrategy" "Block"
                                               "credentialRef" (core-object "secret" (core-object "name" secret-name
                                                                                                  "key" "accessToken"))
                                               "apiKey" (core-object "targetHeaders" (core-object "names" (vector "authorization"))
                                                                     "value" (core-object "template" "Bearer {{ .Token }}")))))
          rules)
    (nreverse rules)))

(defun gr8run-credential-objects (store gr8run &key extra-rules)
  "For GR8RUN's credentials: (resource object) pairs, the status entry of each, and
what could not be built, as three values. EXTRA-RULES go first in its SecurityProfile
(the cluster's, GR8RUN-CLUSTER-OBJECTS)."
  (let* ((metadata (gethash "metadata" gr8run))
         (namespace (gethash "namespace" metadata))
         (name (gethash "name" metadata))
         (spec (gethash "spec" gr8run))
         (pod (gethash "pod" spec))
         (credentials (gethash "credentials" (gethash "policy" spec (core-object)) #()))
         (objects '()) (statuses '()) (refused '()) (rules (reverse extra-rules)))
    (loop for credential across credentials
          for i from 0
          for secret-name = (gr8run-credential-secret-name name i)
          do (handler-case
                 (if (gethash "login" credential)
                     ;; A login: its own Secret, never copied (multigr8-1uy.15).
                     (let ((login-secret (gethash "name" (gethash "secretRef" credential))))
                       (unless (ignore-errors (gr8s.resources::get-core-resource store "secrets" namespace login-secret))
                         (error "Secret ~A is not in namespace ~A" login-secret namespace))
                       (push (core-object "index" i "login" (gethash "login" credential)) statuses)
                       (dolist (rule (gr8run-login-rules (gethash "login" credential) i login-secret))
                         (push rule rules)))
                 (multiple-value-bind (data type) (gr8run-secret-data store namespace credential)
                   (let ((annotations (core-object +gr8run-annotation+ (format nil "~A/~A" namespace name))))
                     ;; A token's sandbox holds a stand-in, minted once and kept here.
                     (unless (gethash "kind" credential)
                       (let* ((existing (ignore-errors (gr8s.resources::get-core-resource store "secrets" namespace secret-name)))
                              (kept (and existing (gethash "annotations" (gethash "metadata" existing) (core-object))))
                              (stand-in (or (and kept (gethash "gr8s.io/stand-in" kept))
                                            (gr8run-new-stand-in (gethash "prefix" credential))))
                              (expires (or (and kept (gethash "gr8s.io/stand-in-expires" kept))
                                           (let ((seconds (and (gethash "ttl" credential)
                                                               (gr8s.resources::certificate-duration-seconds
                                                                (gethash "ttl" credential)))))
                                             (and seconds (gr8s.resources::current-timestamp
                                                           (+ (get-universal-time) seconds)))))))
                         (setf (gethash "gr8s.io/stand-in" annotations) stand-in)
                         (when expires (setf (gethash "gr8s.io/stand-in-expires" annotations) expires))
                         (let ((status (core-object "index" i "standIn" stand-in)))
                           (when (gethash "env" credential) (setf (gethash "env" status) (gethash "env" credential)))
                           (when expires (setf (gethash "expires" status) expires))
                           (push status statuses))))
                     (push (list "secrets" namespace
                                 (core-object "apiVersion" "v1" "kind" "Secret" "type" type "data" data
                                              "metadata" (core-object
                                                          "name" secret-name "namespace" namespace
                                                          "labels" (core-object "app.kubernetes.io/managed-by" "gr8"
                                                                                +gr8-run-label+ pod)
                                                          "annotations" annotations
                                                          "ownerReferences" (gr8run-owner gr8run))))
                           objects)
                     (push (gr8run-security-rule credential i secret-name) rules))))
               (error (condition)
                 (push (format nil "credentials[~D]: ~A" i condition) refused))))
    (when rules
      (push (list "securityprofiles" namespace
                  (core-object "apiVersion" "agents.kruise.io/v1alpha1" "kind" "SecurityProfile"
                               "metadata" (core-object
                                           "name" (format nil "gr8run-~A" name) "namespace" namespace
                                           "labels" (core-object "app.kubernetes.io/managed-by" "gr8")
                                           "annotations" (core-object +gr8run-annotation+
                                                                      (format nil "~A/~A" namespace name))
                                           "ownerReferences" (gr8run-owner gr8run))
                               "spec" (core-object
                                       "selector" (core-object "matchLabels" (core-object +gr8-run-label+ pod))
                                       "rules" (coerce (nreverse rules) 'vector))))
            objects))
    (values (nreverse objects) (nreverse statuses) (nreverse refused))))

(defparameter +gr8run-cluster-grant+ "gr8.gr8s.io/gr8runs-from"
  "On a namespace: the namespaces, comma-separated, whose Gr8Runs may act as its
ServiceAccounts (multigr8-kdw.2). Only one who may change the namespace can set it.")

(defun gr8run-cluster-grant (store gr8run)
  "For GR8RUN's spec.cluster: (values namespace account) when that namespace grants
GR8RUN's and has the account; (values NIL NIL reason) when not; NIL without one."
  (let* ((cluster (gethash "cluster" (gethash "spec" gr8run)))
         (from (gethash "namespace" (gethash "metadata" gr8run))))
    (when cluster
      (let* ((namespace (gethash "namespace" cluster))
             (account (gethash "serviceAccount" cluster))
             (object (ignore-errors (gr8s.resources::get-core-resource store "namespaces" nil namespace)))
             (grants (and object (gethash +gr8run-cluster-grant+ (gethash "annotations" (gethash "metadata" object) (core-object))))))
        (cond ((null object)
               (values nil nil (format nil "cluster: namespace ~A is not there" namespace)))
              ((not (member from (mapcar (lambda (g) (string-trim " " g)) (uiop:split-string (or grants "") :separator ","))
                            :test #'equal))
               (values nil nil (format nil "cluster: namespace ~A doesn't grant Gr8Runs from ~A (annotation ~A)"
                                       namespace from +gr8run-cluster-grant+)))
              ((null (ignore-errors (gr8s.resources::get-core-resource store "serviceaccounts" namespace account)))
               (values nil nil (format nil "cluster: ServiceAccount ~A/~A is not there" namespace account)))
              (t (values namespace account)))))))

(defun gr8run-wanted-copy (object)
  "OBJECT, a stored one, as a wanted one is: without what the store sets."
  (let* ((copy (gr8s.resources::copy-core-object object))
         (metadata (gethash "metadata" copy)))
    (dolist (field '("resourceVersion" "uid" "creationTimestamp" "generation" "managedFields"
                     "deletionTimestamp" "deletionGracePeriodSeconds" "selfLink"))
      (remhash field metadata))
    (remhash "status" copy)
    copy))

(defun gr8run-cluster-objects (store gr8run namespace account-name)
  "For GR8RUN acting as ACCOUNT-NAME in NAMESPACE: its token's Secret, where the node's
proxy looks for it (POD-cluster, beside the Pod, with the API's CA), as a (resource
namespace object) triple, or NIL to keep one still good for a day; and the
SecurityProfile rule putting the token on the run's requests to the API's name."
  (let* ((metadata (gethash "metadata" gr8run))
         (run-namespace (gethash "namespace" metadata))
         (pod (gethash "pod" (gethash "spec" gr8run)))
         (secret-name (concatenate 'string pod "-cluster"))
         (account (gr8s.resources::get-core-resource store "serviceaccounts" namespace account-name))
         (account-uid (gethash "uid" (gethash "metadata" account)))
         (current (ignore-errors (gr8s.resources::get-core-resource store "secrets" run-namespace secret-name)))
         (annotations (and current (gethash "annotations" (gethash "metadata" current) (core-object))))
         (expiry (and annotations (parse-integer (gethash "gr8s.io/expires" annotations "") :junk-allowed t)))
         (keep (and current expiry (equal account-uid (gethash "gr8s.io/account-uid" annotations))
                    (> expiry (+ (gr8s.resources::unix-time-now) (* 24 60 60))))))
    (values
     (list "secrets" run-namespace
           (if keep
               ;; As wanted, not as stored: applied with its resourceVersion, a
               ;; create is refused, and the pass ended there (podster-42oa).
               (gr8run-wanted-copy current)
               (multiple-value-bind (token expires)
                   (gr8s.resources::mint-service-account-token store account :seconds +gr8-run-token-seconds+)
                 (core-object "apiVersion" "v1" "kind" "Secret" "type" "Opaque"
                              "metadata" (core-object
                                          "name" secret-name "namespace" run-namespace
                                          "labels" (core-object "app.kubernetes.io/managed-by" "gr8" +gr8-run-label+ pod)
                                          "annotations" (core-object +gr8run-annotation+ (format nil "~A/~A" run-namespace (gethash "name" metadata))
                                                                     "gr8s.io/expires" (princ-to-string expires)
                                                                     "gr8s.io/account-uid" account-uid)
                                          "ownerReferences" (gr8run-owner gr8run))
                              "data" (core-object
                                      "token" (cl-base64:string-to-base64-string token)
                                      ;; The node's proxy verifies the API against it.
                                      "ca.crt" (cl-base64:string-to-base64-string
                                                (or (getf (gr8s.resources::pod-store-in-cluster-config store) :ca-pem) "")))))))
     (core-object
      "name" "cluster"
      "match" (vector (core-object "domains" (vector gr8s.network::+gr8-run-api-host+) "schemes" (vector "https")))
      "actions" (core-object "tokenTransformation"
                             (core-object "type" "ApiKey" "failStrategy" "Block"
                                          "credentialRef" (core-object "secret" (core-object "name" secret-name "key" "token"))
                                          "apiKey" (core-object "targetHeaders" (core-object "names" (vector "authorization"))
                                                                "value" (core-object "template" "Bearer {{ .Token }}"))))))))

(defun gr8run-record-status (store gr8run built credentials refused &key cluster)
  "Record on GR8RUN what was BUILT, (resource namespace object) triples, each
credential's stand-in, and what was REFUSED, when any of that changed."
  (let* ((metadata (gethash "metadata" gr8run))
         (status (core-object
                  "observedGeneration" (gethash "generation" metadata 1)
                  "built" (coerce (loop for (nil nil object) in built
                                        collect (core-object "kind" (gethash "kind" object)
                                                             "name" (gethash "name" (gethash "metadata" object))))
                                  'vector))))
    (when credentials (setf (gethash "credentials" status) (coerce credentials 'vector)))
    (when refused (setf (gethash "refused" status) (coerce refused 'vector)))
    (when cluster (setf (gethash "cluster" status) cluster))
    (unless (equal (com.inuoe.jzon:stringify status)
                   (com.inuoe.jzon:stringify (gethash "status" gr8run (core-object))))
      (let ((gr8s.resources::*typed-api-status-write* t))
        (ignore-errors
         (gr8s.resources::update-core-resource
          store "gr8runs" (gethash "namespace" metadata) (gethash "name" metadata)
          (lambda (current)
            (setf (gethash "status" current) status)
            current)))))))

(defvar *gr8run-namespaces* '()
  "Namespaces that held a Gr8Run at the last pass: swept once more after their last
one goes, so what it built goes too even before garbage collection gets to it.")

(defun reconcile-gr8runs (store)
  "Build what each Gr8Run's policy asks for, and take away what was built for one
that is gone or no longer asks for it."
  (let ((wanted (make-hash-table :test #'equal))
        (namespaces '()))
    (dolist (gr8run (gr8s.resources::list-core-resources store "gr8runs"))
      (unless (gethash "deletionTimestamp" (gethash "metadata" gr8run))
        (pushnew (gethash "namespace" (gethash "metadata" gr8run)) namespaces :test #'equal)
        ;; Each run on its own: one that fails is said, and the rest are built
        ;; (podster-42oa). What it built before stays wanted, so the sweep keeps it.
        (handler-case
            (reconcile-one-gr8run store gr8run wanted)
          (error (condition)
            (let ((metadata (gethash "metadata" gr8run)))
              (format *error-output* "gr8s: Gr8Run ~A/~A could not be built: ~A~%"
                      (gethash "namespace" metadata) (gethash "name" metadata) condition)
              (keep-gr8run-built gr8run wanted))))))
    (sweep-gr8run-leftovers namespaces wanted store)
    (setf *gr8run-namespaces* namespaces)))

(defun keep-gr8run-built (gr8run wanted)
  "Mark what GR8RUN's status says it built as WANTED, so a pass in which it failed
doesn't take it away."
  (let ((namespace (gethash "namespace" (gethash "metadata" gr8run))))
    (loop for entry across (or (gethash "built" (gethash "status" gr8run (core-object))) #())
          for kind = (gethash "kind" entry)
          for resource = (cond ((equal kind "ClusterNetworkPolicy") "clusternetworkpolicies")
                               ((equal kind "SandboxProfile") "sandboxprofiles")
                               ((equal kind "Secret") "secrets")
                               ((equal kind "SecurityProfile") "securityprofiles"))
          when resource
            do (setf (gethash (list resource (if (member resource '("clusternetworkpolicies" "sandboxprofiles") :test #'equal)
                                                 nil namespace)
                                    (gethash "name" entry))
                              wanted)
                     t))))

(defun reconcile-one-gr8run (store gr8run wanted)
  "Build what GR8RUN's policy asks for, marking it WANTED, and record its status."
  (multiple-value-bind (cluster-namespace account cluster-refusal) (gr8run-cluster-grant store gr8run)
    (multiple-value-bind (cluster-secret cluster-rule)
        (and cluster-namespace (gr8run-cluster-objects store gr8run cluster-namespace account))
      (multiple-value-bind (credential-objects credentials refused)
          (gr8run-credential-objects store gr8run :extra-rules (and cluster-rule (list cluster-rule)))
        (let ((built (append (loop for (resource object) in (gr8run-objects gr8run :cluster-namespace cluster-namespace)
                                   collect (list resource nil object))
                             (and cluster-secret (list cluster-secret))
                             credential-objects)))
          (loop for (resource namespace object) in built
                do (setf (gethash (list resource namespace (gethash "name" (gethash "metadata" object))) wanted) t)
                   (gr8-apply-object store resource namespace object))
          (gr8run-record-status store gr8run built credentials
                                (if cluster-refusal (cons cluster-refusal refused) refused)
                                :cluster (and cluster-namespace
                                              (core-object "namespace" cluster-namespace "serviceAccount" account))))))))

(defun sweep-gr8run-leftovers (namespaces wanted store)
  "Take away what was built for a Gr8Run that is gone or no longer asks for it: what
carries the Gr8Run annotation and isn't WANTED, in NAMESPACES and those of last pass."
  (flet ((sweep (resource namespace)
           (dolist (object (gr8s.resources::list-core-resources store resource namespace))
             (let ((metadata (gethash "metadata" object)))
               (when (and (gethash +gr8run-annotation+ (gethash "annotations" metadata (core-object)))
                          (not (gethash (list resource namespace (gethash "name" metadata)) wanted)))
                 (ignore-errors
                  (gr8s.resources::delete-core-resource store resource namespace (gethash "name" metadata))))))))
    (sweep "clusternetworkpolicies" nil)
    (sweep "sandboxprofiles" nil)
    ;; What a Gr8Run owns goes with it; this takes what it no longer asks for.
    (dolist (namespace (union namespaces *gr8run-namespaces* :test #'equal))
      (sweep "secrets" namespace)
      (sweep "securityprofiles" namespace))))
