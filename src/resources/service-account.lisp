;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Supply namespace-bound ServiceAccount credentials to Pods and authenticate
;;;; them against live account identities. Evaluate stored RBAC policies for the
;;;; authenticated identity before granting in-cluster API resource access.
;;;; Pods mount signed tokens bound to them (see service-account-tokens.lisp).
;;;; Opaque tokens in legacy credential Secrets still authenticate. Either way,
;;;; deleting and recreating an account invalidates its previous credentials.

(in-package #:gr8s.resources)

(defstruct api-service-account-identity
  "Represent a ServiceAccount authenticated by a live, UID-bound credential, with what its token proves as EXTRA."
  namespace name uid extra)

(defun service-account-token-secret-name (name uid)
  "Return a stable Secret name bound to the account NAME and UID."
  (format nil "~A-token-~A" (subseq name 0 (min 220 (length name)))
          (string-downcase (subseq uid 0 8))))

(defun service-account-token-digest (token)
  "Hash a bearer token for private issuer records and constant-time comparisons."
  (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes token)))

(defun service-account-issuer-record-path (store digest)
  "Return the private issuance record path derived from a token DIGEST."
  (merge-pathnames (format nil "credentials/service-accounts/~A.json" (octets-to-hex digest))
                   (pod-store-path store)))

(defun read-service-account-issuer-record (store digest)
  "Read a server-owned issuance record, never a client-writable Secret claim."
  (let ((path (service-account-issuer-record-path store digest)))
    (when (probe-file path) (com.inuoe.jzon:parse path))))

(defun ensure-service-account-credential (store namespace account-name)
  "Return a server-issued credential Secret bound to the live account and Secret UIDs."
  (bt:with-lock-held ((pod-store-credential-lock store))
    (let* ((account (get-core-resource store "serviceaccounts" namespace account-name))
           (uid (gethash "uid" (gethash "metadata" account)))
           (secret-name (service-account-token-secret-name account-name uid))
           (existing (handler-case (get-core-resource store "secrets" namespace secret-name)
                       (kubernetes-error (condition)
                         (unless (= 404 (kubernetes-error-status-code condition)) (error condition))))))
      (when existing
        (let* ((data (gethash "data" existing))
               (token (and data (gethash "token" data)))
               (digest (and token (ironclad:digest-sequence :sha256 (core-base64-bytes token "token"))))
               (record (and digest (read-service-account-issuer-record store digest))))
          (unless (and record (equal namespace (gethash "namespace" record))
                       (equal account-name (gethash "name" record)) (equal uid (gethash "uid" record))
                       (equal (gethash "uid" (gethash "metadata" existing)) (gethash "secretUID" record)))
            (core-resource-error 409 "Conflict" "Existing ServiceAccount credential was not issued for this identity")))
        (return-from ensure-service-account-credential existing))
      (let* ((config (pod-store-in-cluster-config store))
             (token (octets-to-hex (secure-random-octets 32))) (data (core-object)))
        (unless config (error "in-cluster API configuration is unavailable"))
        (loop for (key . value) in (list (cons "token" token) (cons "namespace" namespace)
                                         (cons "ca.crt" (getf config :ca-pem)))
              do (setf (gethash key data) (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes value))))
        (let ((secret
                ;; The credential is the Pod's identity, not a user's write. It
                ;; counts as usage, but quota cannot refuse the Pod's own account.
                (let ((*resource-quota-admission-exempt* t))
                  (create-core-resource store "secrets"
                   (core-object "metadata" (core-object "name" secret-name
                                                        "annotations" (core-object "kubernetes.io/service-account.name" account-name
                                                                                   "kubernetes.io/service-account.uid" uid))
                                "type" "kubernetes.io/service-account-token" "immutable" t "data" data)
                   namespace))))
          (handler-case
              (write-private-text-atomically
               (service-account-issuer-record-path store (service-account-token-digest token))
               (com.inuoe.jzon:stringify
                (core-object "namespace" namespace "name" account-name "uid" uid
                             "secretName" secret-name "secretUID" (gethash "uid" (gethash "metadata" secret)))))
            (error (condition)
              (ignore-errors
                (delete-core-resource store "secrets" namespace secret-name
                                      :uid (gethash "uid" (gethash "metadata" secret))))
              (error condition)))
          secret)))))

(defun reconcile-legacy-token-secrets (store)
  "Fill and prune kubernetes.io/service-account-token Secrets as upstream's tokens controller does
(KEP-2799): a Secret naming a live account by kubernetes.io/service-account.name gets a legacy
token, the cluster CA and its namespace, and the account's UID recorded, while one whose account
is gone, or has been replaced since, is deleted, and its token with it. No Secret is created."
  (let ((ca (getf (pod-store-in-cluster-config store) :ca-pem)))
    (dolist (secret (list-core-resources store "secrets"))
      (when (equal "kubernetes.io/service-account-token" (gethash "type" secret))
        (let* ((metadata (gethash "metadata" secret))
               (namespace (gethash "namespace" metadata)) (name (gethash "name" metadata))
               (annotations (gethash "annotations" metadata (core-object)))
               (account-name (gethash "kubernetes.io/service-account.name" annotations))
               (recorded (gethash "kubernetes.io/service-account.uid" annotations))
               (account (and (stringp account-name)
                             (handler-case (get-core-resource store "serviceaccounts" namespace account-name)
                               (kubernetes-error () nil))))
               (uid (and account (gethash "uid" (gethash "metadata" account))))
               (data (gethash "data" secret (core-object))))
          (handler-case
              (cond ((gethash "deletionTimestamp" metadata))
                    ((or (null account) (and (stringp recorded) (plusp (length recorded)) (not (equal recorded uid))))
                     (delete-core-resource store "secrets" namespace name :uid (gethash "uid" metadata)))
                    ((and ca (notevery (lambda (key) (gethash key data)) '("token" "ca.crt" "namespace")))
                     (let ((token (mint-legacy-service-account-token store account name)))
                       (update-core-resource
                        store "secrets" namespace name
                        (lambda (current)
                          (unless (equal (gethash "uid" metadata) (gethash "uid" (gethash "metadata" current)))
                            (core-resource-error 409 "Conflict" "Secret identity has changed"))
                          (let ((current-data (or (gethash "data" current) (setf (gethash "data" current) (core-object))))
                                (current-annotations (gethash "annotations" (gethash "metadata" current))))
                            (flet ((put (key value)
                                     (unless (gethash key current-data)
                                       (setf (gethash key current-data)
                                             (ag-grpc:base64-encode (trivial-utf-8:string-to-utf-8-bytes value))))))
                              (put "token" token)
                              (put "ca.crt" ca)
                              (put "namespace" namespace))
                            (setf (gethash "kubernetes.io/service-account.uid" current-annotations) uid))
                          current)))))
            (kubernetes-error (condition)
              (unless (member (kubernetes-error-status-code condition) '(404 409 422)) (error condition)))))))))

(defun pod-automount-service-account-p (spec account)
  "Resolve Pod and account automount settings, preserving explicit false values."
  (multiple-value-bind (value present) (gethash "automountServiceAccountToken" spec)
    (if present value
        (multiple-value-bind (value present) (gethash "automountServiceAccountToken" account)
          (if present value t)))))

(defparameter +service-account-mount-path+ "/var/run/secrets/kubernetes.io/serviceaccount"
  "Where a Pod's containers find their automounted API credentials.")

(defparameter +automount-token-seconds+ 3607
  "The lifetime upstream gives automounted tokens, which the node renews before expiry.")

(defun automount-api-access-volume ()
  "Build the projected volume holding a Pod's token, the cluster CA and its namespace, as upstream admission does."
  (core-object
   "name" (format nil "kube-api-access-~A" (string-downcase (subseq (generate-uid) 0 5)))
   "projected"
   (core-object
    "defaultMode" #o644
    "sources"
    (vector (core-object "serviceAccountToken" (core-object "path" "token" "expirationSeconds" +automount-token-seconds+))
            (core-object "configMap" (core-object "name" "kube-root-ca.crt"
                                                  "items" (vector (core-object "key" "ca.crt" "path" "ca.crt"))))
            (core-object "downwardAPI"
                         (core-object "items"
                                      (vector (core-object "path" "namespace"
                                                           "fieldRef" (core-object "apiVersion" "v1"
                                                                                   "fieldPath" "metadata.namespace")))))))))

(defun admit-in-cluster-pod (store pod)
  "Run Pod policy admission, then add the account's pull secrets and credential mounts when the API
is enabled. The KUBERNETES_SERVICE_* variables are not stored: the runtime adds them as it starts a
container, from the kubernetes Service, as upstream's kubelet does."
  (require-namespace-accepts-content store (pod-namespace pod))
  (let ((pod (admit-pod-policies store pod))
        (config (pod-store-in-cluster-config store)))
    (unless config (return-from admit-in-cluster-pod pod))
    (let* ((object (copy-core-object (pod-to-object pod)))
           (spec (gethash "spec" object))
           (namespace (pod-namespace pod))
           (account-name (gethash "serviceAccountName" spec "default"))
           (account (get-core-resource store "serviceaccounts" namespace account-name))
           (mount-p (pod-automount-service-account-p spec account))
           (containers (concatenate 'vector (gethash "initContainers" spec #()) (gethash "containers" spec)))
           ;; A container already mounting this path brought its own credentials.
           (unmounted (remove-if (lambda (container)
                                   (find +service-account-mount-path+ (gethash "volumeMounts" container #()) :test #'equal
                                         :key (lambda (mount) (gethash "mountPath" mount))))
                                 containers))
           (volume (when (and mount-p (plusp (length unmounted))) (automount-api-access-volume))))
      ;; The API server reports the deprecated serviceAccount alias alongside the name.
      (setf (gethash "serviceAccountName" spec) account-name
            (gethash "serviceAccount" spec) account-name)
      ;; A Pod naming no pull secrets uses its account's, and later edits to the account don't change it.
      (when (and (zerop (length (gethash "imagePullSecrets" spec #())))
                 (plusp (length (gethash "imagePullSecrets" account #()))))
        (setf (gethash "imagePullSecrets" spec)
              (map 'vector (lambda (reference) (core-object "name" (gethash "name" reference)))
                   (gethash "imagePullSecrets" account))))
      (when volume
        (setf (gethash "volumes" spec) (concatenate 'vector (gethash "volumes" spec #()) (vector volume))))
      (loop for container across containers
            do (when (and volume (find container unmounted :test #'eq))
                 (setf (gethash "volumeMounts" container)
                       (concatenate 'vector (gethash "volumeMounts" container #())
                                    (vector (core-object "name" (gethash "name" volume)
                                                         "mountPath" +service-account-mount-path+ "readOnly" t))))))
      (parse-pod object :allow-generate-name (null (pod-name pod))))))

(defun authenticate-service-account-token (store token &optional audiences)
  "Authenticate a signed token for AUDIENCES, defaulting to the API's own, or a server-issued opaque credential."
  (unless (and (stringp token) (<= 1 (length token) 4096))
    (return-from authenticate-service-account-token nil))
  (when (find #\. token)
    (return-from authenticate-service-account-token
      (verify-service-account-jwt store token (or audiences (list +service-account-issuer+)))))
  (let* ((digest (service-account-token-digest token))
         (record (read-service-account-issuer-record store digest)))
    (when record
      (let* ((namespace (gethash "namespace" record)) (name (gethash "name" record))
             (account (handler-case (get-core-resource store "serviceaccounts" namespace name)
                        (kubernetes-error () nil)))
             (secret (handler-case (get-core-resource store "secrets" namespace (gethash "secretName" record))
                       (kubernetes-error () nil))))
        (when (and account secret
                   (equal (gethash "uid" record) (gethash "uid" (gethash "metadata" account)))
                   (equal (gethash "secretUID" record) (gethash "uid" (gethash "metadata" secret)))
                   (gethash "data" secret) (gethash "token" (gethash "data" secret))
                   (ironclad:constant-time-equal digest
                    (ironclad:digest-sequence :sha256 (core-base64-bytes (gethash "token" (gethash "data" secret)) "token"))))
          (make-api-service-account-identity :namespace namespace :name name :uid (gethash "uid" record)))))))

(defun rbac-subject-matches-account-p (subject binding-namespace identity)
  "Match live ServiceAccount or verified certificate identities using standard User and Group subjects."
  (let ((username (api-identity-username identity)))
    (cond
      ((equal "ServiceAccount" (gethash "kind" subject))
       (equal username (format nil "system:serviceaccount:~A:~A"
                               (gethash "namespace" subject binding-namespace) (gethash "name" subject))))
      ((equal "User" (gethash "kind" subject)) (equal (gethash "name" subject) username))
      ((equal "Group" (gethash "kind" subject))
       (find (gethash "name" subject) (api-identity-groups identity) :test #'equal)))))

(defun rbac-rule-allows-p (rule verb group resource name url)
  "Evaluate one RBAC policy rule for a resource or nonresource request."
  (and (or (find "*" (gethash "verbs" rule) :test #'equal)
           (find verb (gethash "verbs" rule) :test #'equal))
       (if resource
           (and (or (find "*" (gethash "apiGroups" rule) :test #'equal)
                    (find group (gethash "apiGroups" rule) :test #'equal))
                (some (lambda (pattern)
                        (or (equal pattern "*") (equal pattern resource)
                            (and (uiop:string-prefix-p "*/" pattern)
                                 (uiop:string-suffix-p resource (subseq pattern 1)))))
                      (gethash "resources" rule))
                (or (null (gethash "resourceNames" rule))
                    (zerop (length (gethash "resourceNames" rule)))
                    (and name (find name (gethash "resourceNames" rule) :test #'equal))))
           (some (lambda (pattern)
                   (or (equal pattern url)
                       (and (uiop:string-suffix-p pattern "*")
                            (uiop:string-prefix-p (subseq pattern 0 (1- (length pattern))) url))))
                 (gethash "nonResourceURLs" rule)))))

(defparameter +discovery-url-patterns+
  '("/api" "/api/*" "/apis" "/apis/*" "/openapi" "/openapi/*" "/version" "/version/"
    "/healthz" "/livez" "/readyz")
  "The URLs upstream's system:discovery and system:public-info-viewer roles grant to every
authenticated user, which gr8s answers without stored RBAC objects.")

(defun authenticated-default-grant-p (identity verb group resource url)
  "Report what upstream's default bindings grant every authenticated user: reading the
discovery and health URLs, and creating self reviews (system:basic-user). The URLs are
non-resource URLs, as RBAC's nonResourceURLs are: a request for a RESOURCE under /api or
/apis is never granted by them, or every user could read every named object."
  (and (find "system:authenticated" (api-identity-groups identity) :test #'equal)
       (if (and url (null resource))
           (and (member verb '("get" "head") :test #'equal)
                (some (lambda (pattern)
                        (if (uiop:string-suffix-p pattern "*")
                            (uiop:string-prefix-p (subseq pattern 0 (1- (length pattern))) url)
                            (equal pattern url)))
                      +discovery-url-patterns+))
           (and (equal verb "create")
                (or (and (equal group "authorization.k8s.io")
                         (member resource '("selfsubjectaccessreviews" "selfsubjectrulesreviews") :test #'equal))
                    (and (equal group "authentication.k8s.io") (equal resource "selfsubjectreviews")))))
       t))

(defvar *authorizer-chain* nil
  "The authorization chain --authorization-config configures, a function of the store and request
returning :allow, :deny or NIL, or NIL for gr8s's fixed chain (KEP-3221).")

(defun service-account-authorized-p (store identity verb group resource name namespace &optional url)
  "Honor the verified system:masters group, as upstream's privileged-group authorizer always does
first, then ask the configured authorizer chain, or by default the Node authorizer and RBAC."
  (when (find "system:masters" (api-identity-groups identity) :test #'equal)
    (return-from service-account-authorized-p t))
  (when *authorizer-chain*
    (return-from service-account-authorized-p
      (eq :allow (funcall *authorizer-chain* store identity verb group resource name namespace url))))
  (or (node-authorizer-allows-p store identity verb group resource name namespace)
      (rbac-authorized-p store identity verb group resource name namespace url)))

(defun rbac-authorized-p (store identity verb group resource name namespace &optional url)
  "The RBAC authorizer: the grants every authenticated user has, then the applicable live
RoleBindings and ClusterRoleBindings."
  (when (authenticated-default-grant-p identity verb group resource url)
    (return-from rbac-authorized-p t))
  (let ((bindings (append (list-core-resources store "clusterrolebindings")
                          (when namespace (list-core-resources store "rolebindings" namespace)))))
    (some
     (lambda (binding)
       (let* ((binding-namespace (gethash "namespace" (gethash "metadata" binding)))
              (reference (gethash "roleRef" binding)))
         (and (some (lambda (subject) (rbac-subject-matches-account-p subject binding-namespace identity))
                    (gethash "subjects" binding))
              (let ((role (handler-case
                              (get-core-resource store
                               (if (equal "ClusterRole" (gethash "kind" reference)) "clusterroles" "roles")
                               (unless (equal "ClusterRole" (gethash "kind" reference)) binding-namespace)
                               (gethash "name" reference))
                            (kubernetes-error () nil))))
                (and role (some (lambda (rule) (rbac-rule-allows-p rule verb group resource name url))
                                (gethash "rules" role)))))))
     bindings)))

(defun rbac-identity-covers-rule-p (store identity rule namespace)
  "True when IDENTITY is already authorized for every permission RULE would grant
in NAMESPACE, so conferring it is not a privilege escalation. Mirrors upstream's
rule-covering check by asking the live authorizer for each (verb x apiGroup x
resource[/name]) or (verb x nonResourceURL) the rule confers."
  (flet ((authz (verb group resource name url)
           (service-account-authorized-p store identity verb group resource name namespace url)))
    (let ((verbs (coerce (gethash "verbs" rule #()) 'list))
          (urls (coerce (gethash "nonResourceURLs" rule #()) 'list)))
      (if urls
          (every (lambda (verb)
                   (every (lambda (url) (authz verb nil nil nil url)) urls))
                 verbs)
          (let ((groups (coerce (gethash "apiGroups" rule #()) 'list))
                (resources (coerce (gethash "resources" rule #()) 'list))
                (names (coerce (gethash "resourceNames" rule #()) 'list)))
            (every
             (lambda (verb)
               (every
                (lambda (group)
                  (every
                   (lambda (resource)
                     (if names
                         (every (lambda (name) (authz verb group resource name nil)) names)
                         (authz verb group resource nil nil)))
                   resources))
                groups))
             verbs))))))

(defparameter +rbac-full-authority-rules+
  (vector (core-object "verbs" #("*") "apiGroups" #("*") "resources" #("*"))
          (core-object "verbs" #("*") "nonResourceURLs" #("*")))
  "Upstream's fullAuthority: every verb on every resource and every non-resource URL.")

(defun confirm-rbac-role-grant-authorized (store identity rules cluster-p name namespace
                                           &key aggregating)
  "Reject a Role/ClusterRole write that grants permissions IDENTITY does not hold,
unless IDENTITY has the 'escalate' verb on the role resource -- upstream's
privilege-escalation prevention for roles/clusterroles. AGGREGATING (the new or the
stored ClusterRole has an aggregationRule, which can gather any role's rules) needs,
as upstream's does, 'escalate' or full authority (podster-g4nm.8). A NIL IDENTITY
(internal or bootstrap write) and system:masters are allowed; the latter via the
authorizer."
  (when (and store identity)
    (let ((role-resource (if cluster-p "clusterroles" "roles")))
      (unless (service-account-authorized-p store identity "escalate"
                                            "rbac.authorization.k8s.io" role-resource name namespace)
        (loop for rule across rules
              unless (rbac-identity-covers-rule-p store identity rule namespace)
                do (core-resource-error
                    403 "Forbidden"
                    "User ~A may not grant RBAC permissions it does not itself hold (needs 'escalate' on ~A)"
                    (api-identity-username identity) role-resource))
        (when aggregating
          (loop for rule across +rbac-full-authority-rules+
                unless (rbac-identity-covers-rule-p store identity rule nil)
                  do (core-resource-error
                      403 "Forbidden"
                      "User ~A must have cluster-admin privileges to use the aggregationRule (or 'escalate' on ~A)"
                      (api-identity-username identity) role-resource)))))))

(defun confirm-rbac-binding-authorized (store identity object cluster-p namespace)
  "Reject a RoleBinding/ClusterRoleBinding write to a role whose permissions IDENTITY
does not hold, unless IDENTITY has the 'bind' verb on the referenced role --
upstream's privilege-escalation prevention for bindings. A role that can't be resolved
is refused, as upstream does, so a binding can't wait for a role created later
(podster-g4nm.9). A NIL IDENTITY and system:masters are allowed."
  (when (and store identity)
    (let* ((ref (gethash "roleRef" object))
           (cluster-role-p (equal "ClusterRole" (gethash "kind" ref)))
           (role-resource (if cluster-role-p "clusterroles" "roles"))
           (role-name (gethash "name" ref))
           (role-namespace (unless cluster-role-p namespace))
           ;; The namespace the binding actually confers access in.
           (covering-namespace (unless cluster-p namespace)))
      (unless (service-account-authorized-p store identity "bind"
                                            "rbac.authorization.k8s.io" role-resource role-name role-namespace)
        (let ((role (handler-case (get-core-resource store role-resource role-namespace role-name)
                      (kubernetes-error () nil))))
          (unless role
            (core-resource-error
             403 "Forbidden"
             "User ~A may not bind role ~A, which can't be resolved (needs 'bind')"
             (api-identity-username identity) role-name))
          (loop for rule across (gethash "rules" role #())
                unless (rbac-identity-covers-rule-p store identity rule covering-namespace)
                  do (core-resource-error
                      403 "Forbidden"
                      "User ~A may not bind role ~A whose permissions it does not itself hold (needs 'bind')"
                      (api-identity-username identity) role-name)))))))

(defun ensure-default-service-account (store namespace)
  "Create the namespace's default ServiceAccount without replacing an existing identity.
It passes admission as upstream's service account controller's create does."
  (handler-case
      (let ((*resource-quota-admission-exempt* t))
        (controller-create-core-resource store "serviceaccounts"
                                         (core-object "metadata" (core-object "name" "default")) namespace
                                         "service-account-controller"))
    (kubernetes-error (condition)
      (if (= 409 (kubernetes-error-status-code condition))
          (get-core-resource store "serviceaccounts" namespace "default")
          (error condition)))))

(defun ensure-system-cluster-roles (store)
  "Create the upstream bootstrap ClusterRoles clients bind to by name, keeping any existing one."
  (ensure-default-cluster-roles store)
  (ensure-default-rbac-object
   store "clusterroles"
   (core-object "metadata" (default-rbac-metadata "system:service-account-issuer-discovery")
                "rules" (vector (core-object "nonResourceURLs" #("/.well-known/openid-configuration" "/openid/v1/jwks")
                                             "verbs" #("get")))))
  ;; As upstream's bootstrap policy (KEP-1393): every service account may read the issuer's
  ;; discovery document and keys, so workloads can verify service account tokens.
  (ensure-default-rbac-object
   store "clusterrolebindings"
   (core-object "metadata" (default-rbac-metadata "system:service-account-issuer-discovery")
                "roleRef" (core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "ClusterRole"
                                       "name" "system:service-account-issuer-discovery")
                "subjects" (vector (core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "Group"
                                                "name" "system:serviceaccounts"))))
  ;; As upstream's bootstrap policy (KEP-2862): full access to every kubelet API subresource,
  ;; the fine-grained ones included, for the API server and administrators to bind.
  (ensure-default-rbac-object
   store "clusterroles"
   (core-object "metadata" (default-rbac-metadata "system:kubelet-api-admin")
                "rules" (vector (core-object "apiGroups" #("") "resources" #("nodes") "verbs" #("get" "list" "watch"))
                                (core-object "apiGroups" #("") "resources" #("nodes") "verbs" #("proxy"))
                                (core-object "apiGroups" #("")
                                             "resources" #("nodes/proxy" "nodes/metrics" "nodes/stats" "nodes/log"
                                                           "nodes/spec" "nodes/checkpoint" "nodes/configz"
                                                           "nodes/healthz" "nodes/pods")
                                             "verbs" #("*")))))
  (ensure-default-rbac-object
   store "clusterroles"
   (core-object "metadata" (default-rbac-metadata "system:auth-delegator")
                "rules" (vector (core-object "apiGroups" #("authentication.k8s.io") "resources" #("tokenreviews")
                                             "verbs" #("create"))
                                (core-object "apiGroups" #("authorization.k8s.io") "resources" #("subjectaccessreviews")
                                             "verbs" #("create"))))))

(defun ensure-native-bootstrap-namespaces (store)
  "Create the standard namespaces and their default accounts for a native cluster."
  (dolist (name '("default" "kube-system" "kube-public" "kube-node-lease"))
    (handler-case
        (create-core-resource store "namespaces"
         (core-object "metadata" (core-object "name" name
                                              "labels" (core-object "kubernetes.io/metadata.name" name))) nil)
      (kubernetes-error (condition)
        (unless (= 409 (kubernetes-error-status-code condition)) (error condition))))
    (ensure-default-service-account store name))
  (ensure-system-priority-classes store)
  (ensure-system-cluster-roles store)
  (ensure-extension-apiserver-rbac store))

(defun ensure-namespace-root-ca (store namespace)
  "Publish the actual native API trust anchor without rotating the ConfigMap identity."
  (let* ((ca (getf (pod-store-in-cluster-config store) :ca-pem))
         (existing (handler-case (get-core-resource store "configmaps" namespace "kube-root-ca.crt")
                     (kubernetes-error (condition)
                       (unless (= 404 (kubernetes-error-status-code condition)) (error condition))))))
    (when ca
      (cond
        ((null existing)
         (let ((owner (get-core-resource store "namespaces" nil namespace)))
           (let ((*resource-quota-admission-exempt* t))
             (controller-create-core-resource
              store "configmaps"
              (core-object "metadata" (core-object "name" "kube-root-ca.crt"
                                        "ownerReferences" (vector (core-object "apiVersion" "v1" "kind" "Namespace"
                                                                  "name" namespace "uid" (gethash "uid" (gethash "metadata" owner)))))
                           "data" (core-object "ca.crt" ca))
              namespace "root-ca-cert-publisher"))))
        ((not (equal ca (gethash "ca.crt" (or (gethash "data" existing) (core-object)))))
         (controller-update-core-resource
          store "configmaps" namespace "kube-root-ca.crt"
          (lambda (object)
            (unless (gethash "data" object) (setf (gethash "data" object) (core-object)))
            (setf (gethash "ca.crt" (gethash "data" object)) ca)
            object)
          "root-ca-cert-publisher"))))))

(defparameter +kube-apiserver-serving-signer+ "kubernetes.io/kube-apiserver-serving")

(defun kube-apiserver-serving-bundle-name (ca)
  "Upstream's name for the kube-apiserver-serving ClusterTrustBundle of CA: the signer with ':' for
'/', then the first twelve bytes of the bundle's SHA-256 in hex."
  (format nil "~A:~A" (substitute #\: #\/ +kube-apiserver-serving-signer+)
          (string-downcase (octets-to-hex (subseq (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes ca)) 0 12)))))

(defun ensure-kube-apiserver-serving-bundle (store)
  "Publish the API server's serving CA as the kubernetes.io/kube-apiserver-serving ClusterTrustBundle,
as upstream's clustertrustbundlepublisher does (KEP-3257): one bundle named for its content, and
any other bundle of that signer removed."
  (let ((ca (getf (pod-store-in-cluster-config store) :ca-pem)))
    (when ca
      (let* ((name (kube-apiserver-serving-bundle-name ca))
             (existing (ignore-errors (get-core-resource store "clustertrustbundles" nil name))))
        (cond ((null existing)
               (controller-create-core-resource
                store "clustertrustbundles"
                (core-object "apiVersion" "certificates.k8s.io/v1" "kind" "ClusterTrustBundle"
                             "metadata" (core-object "name" name)
                             "spec" (core-object "signerName" +kube-apiserver-serving-signer+ "trustBundle" ca))
                nil "kube-apiserver-serving-clustertrustbundle-publisher"))
              ((not (equal ca (gethash "trustBundle" (gethash "spec" existing))))
               (controller-update-core-resource
                store "clustertrustbundles" nil name
                (lambda (object) (setf (gethash "trustBundle" (gethash "spec" object)) ca) object)
                "kube-apiserver-serving-clustertrustbundle-publisher")))
        (dolist (bundle (list-core-resources store "clustertrustbundles"))
          (let ((other (gethash "name" (gethash "metadata" bundle))))
            (when (and (equal +kube-apiserver-serving-signer+ (gethash "signerName" (gethash "spec" bundle)))
                       (not (equal other name)))
              (handler-case (delete-core-resource store "clustertrustbundles" nil other)
                (kubernetes-error (condition)
                  (unless (= 404 (kubernetes-error-status-code condition)) (error condition)))))))
        name))))

(defun ensure-native-namespace-root-cas (store)
  "Initialize CA ConfigMaps for persisted namespaces once the native CA is available, and the
kube-apiserver-serving ClusterTrustBundle."
  (dolist (namespace (list-core-resources store "namespaces"))
    (ensure-namespace-root-ca store (gethash "name" (gethash "metadata" namespace))))
  (handler-case (ensure-kube-apiserver-serving-bundle store)
    (kubernetes-error (condition)
      (format *error-output* "~&kube-apiserver-serving ClusterTrustBundle: ~A~%" (kubernetes-error-message condition)))))

(defun complete-created-bootstrap-resource (store resource object dry-run)
  "Create the default account and API trust anchor after a real Namespace is admitted."
  (when (and (equal resource "namespaces") (not dry-run) (pod-store-in-cluster-config store))
    (let ((namespace (gethash "name" (gethash "metadata" object))))
      ;; Admission may refuse either for now; the Namespace stands, and the
      ;; controller pass tries again, as upstream's controllers retry.
      (dolist (ensure (list #'ensure-default-service-account #'ensure-namespace-root-ca))
        (handler-case (funcall ensure store namespace)
          (kubernetes-error (condition)
            (format *error-output* "~&Namespace ~A defaults: ~A~%" namespace (kubernetes-error-message condition)))))))
  object)

;;; Node authorization: a kubelet reads what the Pods bound to its node use, as
;;; upstream's node authorizer allows from its graph, and nothing more of those kinds.

(defun node-identity-name (identity)
  "Return the node name a system:node:<name> identity in system:nodes speaks for, or NIL."
  (let ((username (api-identity-username identity)))
    (and (uiop:string-prefix-p "system:node:" username)
         (find "system:nodes" (api-identity-groups identity) :test #'equal)
         (subseq username (length "system:node:")))))

(defun pod-references (pod-object kind)
  "List the names of the KIND objects (:secret, :configmap or :claim) POD-OBJECT's spec uses."
  (let ((spec (gethash "spec" pod-object)) (names nil))
    (labels ((add (name) (when (stringp name) (pushnew name names :test #'equal)))
             (each (value visit) (when (vectorp value) (map nil visit value)))
             (env (container)
               (each (gethash "env" container)
                     (lambda (variable)
                       (let ((from (gethash "valueFrom" variable)))
                         (when (hash-table-p from)
                           (add (table-get from (if (eq kind :secret) "secretKeyRef" "configMapKeyRef") "name"))))))
               (each (gethash "envFrom" container)
                     (lambda (source) (add (table-get source (if (eq kind :secret) "secretRef" "configMapRef") "name"))))))
      (dolist (field '("containers" "initContainers" "ephemeralContainers"))
        (unless (eq kind :claim) (each (gethash field spec) #'env)))
      (when (eq kind :secret)
        (each (gethash "imagePullSecrets" spec) (lambda (reference) (add (gethash "name" reference)))))
      (each (gethash "volumes" spec)
            (lambda (volume)
              (ecase kind
                (:secret (add (table-get volume "secret" "secretName")))
                (:configmap (add (table-get volume "configMap" "name")))
                (:claim (add (table-get volume "persistentVolumeClaim" "claimName"))
                 (when (hash-table-p (gethash "ephemeral" volume))
                   (add (format nil "~A-~A" (table-get pod-object "metadata" "name") (gethash "name" volume))))))
              (unless (eq kind :claim)
                (each (table-get volume "projected" "sources")
                      (lambda (source)
                        (add (table-get source (if (eq kind :secret) "secret" "configMap") "name"))))))))
    names))

(defun node-authorizer-allows-p (store identity verb group resource name namespace)
  "Allow a node to get a Secret, ConfigMap or PersistentVolumeClaim a Pod bound to it uses, and to
review tokens and access for the requests its kubelet endpoints receive, as upstream's node rules do."
  ;; KEP-4381: as upstream's node authorizer, a node creates ResourceSlices, and reads or
  ;; changes only those naming it; NodeRestriction checks what it creates and deletes.
  (when (and (node-identity-name identity) (equal group "resource.k8s.io") (equal resource "resourceslices"))
    (return-from node-authorizer-allows-p
      (or (equal verb "create")
          (and (member verb '("get" "update" "patch" "delete") :test #'equal) name
               (let ((slice (gethash (core-resource-key "resourceslices" nil name) (pod-store-resources store))))
                 (and slice (equal (node-identity-name identity) (table-get slice "spec" "nodeName"))))))))
  (when (and (node-identity-name identity) (equal verb "create")
             (or (and (equal group "authentication.k8s.io") (equal resource "tokenreviews"))
                 (and (equal group "authorization.k8s.io")
                      (member resource '("subjectaccessreviews" "localsubjectaccessreviews") :test #'equal))))
    (return-from node-authorizer-allows-p t))
  (let ((node (node-identity-name identity))
        (kind (and (equal group "") (cdr (assoc resource '(("secrets" . :secret) ("configmaps" . :configmap)
                                                            ("persistentvolumeclaims" . :claim))
                                                :test #'equal)))))
    (and node kind name namespace (equal verb "get")
         (some (lambda (pod)
                 (let ((object (pod-to-object pod)))
                   (and (equal node (table-get object "spec" "nodeName"))
                        (member name (pod-references object kind) :test #'equal))))
               (list-pods store namespace))
         t)))
